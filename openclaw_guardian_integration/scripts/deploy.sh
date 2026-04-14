#!/usr/bin/env bash
# ============================================================================
# Guardian-OpenClaw Integration - Deployment Script
# Sprint 4 - Production Deployment
#
# This script handles the complete deployment of the Guardian-OpenClaw
# integration stack, including prerequisite checks, image building,
# service orchestration, and health verification.
#
# Usage: ./scripts/deploy.sh [--skip-build] [--services-only]
# ============================================================================

set -euo pipefail

# ============================================================================
# Configuration
# ============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${PROJECT_ROOT}/.env"

# Docker Compose files
COMPOSE_BASE="${PROJECT_ROOT}/docker-compose.yml"
COMPOSE_INTEGRATION="${PROJECT_ROOT}/docker-compose.integration.yml"

# Timeout settings
FUSE_MOUNT_TIMEOUT=60
HEALTH_CHECK_TIMEOUT=120
HEALTH_CHECK_INTERVAL=5

# Flags
SKIP_BUILD=false
SERVICES_ONLY=false
VERBOSE=false

# Colors for output
if [[ -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[0;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    CYAN=''
    BOLD=''
    NC=''
fi

# ============================================================================
# Helper Functions
# ============================================================================

log_info() {
    echo -e "${CYAN}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

log_step() {
    echo -e "\n${BOLD}${BLUE}==>${NC} ${BOLD}$1${NC}\n"
}

log_substep() {
    echo -e "  ${CYAN}->${NC} $1"
}

show_usage() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --skip-build     Skip building Docker images (use existing)
  --services-only  Only start Guardian services (no OpenClaw integration)
  --verbose        Enable verbose output
  -h, --help       Show this help message

Description:
  Deploys the Guardian-OpenClaw integration stack:
  1. Checks prerequisites (Docker, environment variables)
  2. Builds Guardian agent Docker image
  3. Starts Guardian services (FUSE, KeyAgent)
  4. Waits for FUSE mount to be ready
  5. Starts OpenClaw integration services
  6. Runs health checks

Examples:
  $(basename "$0")                    # Full deployment
  $(basename "$0") --skip-build       # Deploy without rebuilding
  $(basename "$0") --services-only    # Start Guardian services only

EOF
}

check_command() {
    local cmd="$1"
    local package="${2:-$1}"

    if ! command -v "$cmd" &> /dev/null; then
        log_error "Required command '$cmd' not found."
        log_info "Install with: apt-get install $package (Linux) or choco install $package (Windows)"
        return 1
    fi
    return 0
}

# ============================================================================
# Prerequisite Checks
# ============================================================================

check_prerequisites() {
    log_step "Checking Prerequisites"

    local errors=0

    # Check Docker
    if check_command docker; then
        if ! docker info &> /dev/null; then
            log_error "Docker daemon is not running or you don't have permission to access it."
            log_info "Start Docker or add your user to the docker group."
            ((errors++))
        else
            local docker_version
            docker_version=$(docker --version)
            log_success "Docker is available: $docker_version"
        fi
    else
        ((errors++))
    fi

    # Check Docker Compose (support both v1 and v2)
    if docker compose version &> /dev/null; then
        COMPOSE_CMD="docker compose"
        log_success "Docker Compose (v2) is available: $(docker compose version --short)"
    elif command -v docker-compose &> /dev/null; then
        COMPOSE_CMD="docker-compose"
        log_success "Docker Compose (v1) is available: $(docker-compose --version)"
    else
        log_error "Docker Compose is not installed."
        log_info "Install with: apt-get install docker-compose-plugin (v2) or docker-compose (v1)"
        ((errors++))
    fi

    # Check environment file
    if [[ ! -f "${ENV_FILE}" ]]; then
        log_error "Environment file not found: ${ENV_FILE}"
        log_info "Run ./scripts/setup-environment.sh first to create it."
        ((errors++))
    else
        log_success "Environment file found: ${ENV_FILE}"
    fi

    # Load environment and verify required variables
    if [[ -f "${ENV_FILE}" ]]; then
        log_info "Loading environment variables..."
        # shellcheck source=/dev/null
        source "${ENV_FILE}"

        local required_vars=(
            "GUARDIAN_MASTER_KEY"
            "GUARDIAN_TOKEN"
            "UID"
            "GID"
        )

        for var in "${required_vars[@]}"; do
            if [[ -z "${!var:-}" ]]; then
                log_error "Required environment variable is not set: $var"
                ((errors++))
            else
                log_substep "$var is set"
            fi
        done
    fi

    # Check seccomp profile
    if [[ ! -f "${PROJECT_ROOT}/seccomp-guardian.json" ]]; then
        log_error "Seccomp profile not found: ${PROJECT_ROOT}/seccomp-guardian.json"
        ((errors++))
    else
        log_success "Seccomp profile found"
    fi

    # Check OpenClaw configuration
    if [[ ! -f "${PROJECT_ROOT}/config/openclaw-guardian.json" ]]; then
        log_warning "OpenClaw configuration not found: ${PROJECT_ROOT}/config/openclaw-guardian.json"
        log_info "Will use default configuration"
    else
        log_success "OpenClaw configuration found"
    fi

    # Check Docker Compose files
    if [[ ! -f "${COMPOSE_BASE}" ]]; then
        log_error "Base docker-compose file not found: ${COMPOSE_BASE}"
        ((errors++))
    else
        log_success "Base compose file found"
    fi

    if [[ ! -f "${COMPOSE_INTEGRATION}" ]]; then
        log_error "Integration docker-compose file not found: ${COMPOSE_INTEGRATION}"
        ((errors++))
    else
        log_success "Integration compose file found"
    fi

    if [[ $errors -gt 0 ]]; then
        log_error "Prerequisite check failed with $errors error(s)"
        return 1
    fi

    log_success "All prerequisites met"
    return 0
}

# ============================================================================
# Docker Operations
# ============================================================================

create_network() {
    log_step "Creating Docker Network"

    local network_name="guardian_net"

    if docker network inspect "$network_name" &> /dev/null; then
        log_info "Network '$network_name' already exists"
    else
        log_info "Creating network '$network_name'..."
        docker network create --driver bridge --subnet 172.28.0.0/16 "$network_name"
        log_success "Network '$network_name' created"
    fi
}

create_volumes() {
    log_step "Creating Docker Volumes"

    local volumes=(
        "guardian_socket"
        "guardian_mounted"
    )

    for vol in "${volumes[@]}"; do
        if docker volume inspect "$vol" &> /dev/null; then
            log_info "Volume '$vol' already exists"
        else
            log_info "Creating volume '$vol'..."
            docker volume create "$vol"
            log_success "Volume '$vol' created"
        fi
    done

    # Ensure workspace directory exists with proper permissions for non-root user
    local workspace_dir="${PROJECT_ROOT}/data/workspace"
    if [[ ! -d "$workspace_dir" ]]; then
        log_info "Creating workspace directory with proper permissions..."
        mkdir -p "$workspace_dir"
        # Set ownership to UID:GID (default 1000:1000) for non-root container user
        if [[ "$(uname -s)" != "MINGW"* ]] && [[ "$(uname -s)" != "MSYS"* ]] && [[ "$(uname -s)" != "CYGWIN"* ]]; then
            chown -R "${UID:-1000}:${GID:-1000}" "$workspace_dir" 2>/dev/null || true
        fi
        log_success "Workspace directory created: $workspace_dir"
    fi
}

build_guardian_agent() {
    if [[ "${SKIP_BUILD}" == "true" ]]; then
        log_info "Skipping build (--skip-build)"
        return 0
    fi

    log_step "Building Guardian Agent Image"

    local dockerfile_path="${PROJECT_ROOT}/docker/guardian-agent/Dockerfile"

    if [[ ! -f "$dockerfile_path" ]]; then
        log_error "Dockerfile not found: $dockerfile_path"
        return 1
    fi

    log_info "Building guardian-agent:latest..."
    cd "${PROJECT_ROOT}"

    # Build with arguments (use both compose files for proper dependency resolution)
    $COMPOSE_CMD -f "${COMPOSE_BASE}" -f "${COMPOSE_INTEGRATION}" build guardian-agent

    log_success "Guardian agent image built successfully"
}

start_guardian_services() {
    log_step "Starting Guardian Services"

    cd "${PROJECT_ROOT}"

    log_info "Starting guardian-fuse and guardian-keyagent..."

    # Start core Guardian services
    $COMPOSE_CMD -f "${COMPOSE_BASE}" up -d guardian-fuse guardian-keyagent

    log_success "Guardian services started"
}

wait_for_fuse_mount() {
    log_step "Waiting for FUSE Mount"

    local timeout="${FUSE_MOUNT_TIMEOUT}"
    local elapsed=0

    log_info "Waiting up to ${timeout}s for FUSE mount to be ready..."

    while [[ $elapsed -lt $timeout ]]; do
        # Check if guardian-fuse container is healthy
        if docker inspect --format='{{.State.Health.Status}}' guardian-fuse 2>/dev/null | grep -q "healthy"; then
            log_success "FUSE mount is ready"
            return 0
        fi

        # Also check if the socket exists
        if docker exec guardian-fuse test -S /var/run/guardian/guardian.sock 2>/dev/null; then
            log_success "Guardian socket is ready"
            return 0
        fi

        log_substep "Waiting... (${elapsed}s/${timeout}s)"
        sleep "${HEALTH_CHECK_INTERVAL}"
        ((elapsed += HEALTH_CHECK_INTERVAL))
    done

    # CRITICAL: FUSE mount failure must stop deployment
    log_error "FUSE mount not ready after timeout (${timeout}s)"
    log_error "Guardian services failed to start properly"
    log_info "Check status with: docker logs guardian-fuse"
    log_info "Check container status with: docker ps -a | grep guardian"
    return 1
}

start_openclaw_integration() {
    if [[ "${SERVICES_ONLY}" == "true" ]]; then
        log_info "Skipping OpenClaw integration (--services-only)"
        return 0
    fi

    log_step "Starting OpenClaw Integration"

    cd "${PROJECT_ROOT}"

    log_info "Starting OpenClaw Gateway and Guardian Agent..."

    # Start integration services
    if ! $COMPOSE_CMD -f "${COMPOSE_BASE}" -f "${COMPOSE_INTEGRATION}" up -d openclaw-gateway guardian-agent; then
        log_error "Failed to start OpenClaw integration services"
        return 1
    fi

    log_success "OpenClaw integration services started"
    return 0
}

run_health_checks() {
    log_step "Running Health Checks"

    local timeout="${HEALTH_CHECK_TIMEOUT}"
    local elapsed=0
    local errors=0

    log_info "Checking service health (timeout: ${timeout}s)..."

    # Check OpenClaw Gateway
    log_substep "Checking openclaw-gateway..."
    elapsed=0
    while [[ $elapsed -lt $timeout ]]; do
        if docker inspect --format='{{.State.Health.Status}}' openclaw-gateway 2>/dev/null | grep -q "healthy"; then
            log_success "openclaw-gateway is healthy"
            break
        fi
        sleep "${HEALTH_CHECK_INTERVAL}"
        ((elapsed += HEALTH_CHECK_INTERVAL))
        if [[ $elapsed -ge $timeout ]]; then
            log_error "openclaw-gateway health check timed out - CRITICAL"
            log_info "Check logs: docker logs openclaw-gateway"
            ((errors++))
        fi
    done

    # Check Guardian Agent
    elapsed=0
    log_substep "Checking guardian-agent..."
    while [[ $elapsed -lt $timeout ]]; do
        if docker inspect --format='{{.State.Health.Status}}' guardian-agent 2>/dev/null | grep -q "healthy"; then
            log_success "guardian-agent is healthy"
            break
        fi
        sleep "${HEALTH_CHECK_INTERVAL}"
        ((elapsed += HEALTH_CHECK_INTERVAL))
        if [[ $elapsed -ge $timeout ]]; then
            log_error "guardian-agent health check timed out - CRITICAL"
            log_info "Check logs: docker logs guardian-agent"
            ((errors++))
        fi
    done

    # Basic connectivity test (non-critical warning)
    log_substep "Testing Gateway connectivity..."
    if command -v curl &> /dev/null; then
        if curl -sf "http://localhost:${GATEWAY_PORT:-18789}/health" > /dev/null 2>&1; then
            log_success "Gateway health endpoint responding"
        else
            log_warning "Gateway health endpoint not responding (may still be starting)"
        fi
    elif command -v wget &> /dev/null; then
        if wget -qO- "http://localhost:${GATEWAY_PORT:-18789}/health" > /dev/null 2>&1; then
            log_success "Gateway health endpoint responding"
        else
            log_warning "Gateway health endpoint not responding (may still be starting)"
        fi
    else
        log_warning "No HTTP client found (curl/wget), skipping health endpoint check"
    fi

    # Show service status
    echo ""
    log_info "Service Status:"
    $COMPOSE_CMD -f "${COMPOSE_BASE}" -f "${COMPOSE_INTEGRATION}" ps

    if [[ $errors -gt 0 ]]; then
        log_error "Health checks failed with $errors error(s)"
        return 1
    fi

    return 0
}

show_deployment_info() {
    log_step "Deployment Complete"

    cat << EOF
${GREEN}Guardian-OpenClaw deployment completed!${NC}

${CYAN}Services:${NC}
  - openclaw-gateway  : http://localhost:${GATEWAY_PORT:-18789}
  - guardian-fuse     : FUSE mount at /guarded
  - guardian-keyagent : Token generation service
  - guardian-agent    : Sandboxed agent runtime

${CYAN}Useful Commands:${NC}
  View logs:
    $COMPOSE_CMD -f docker-compose.yml -f docker-compose.integration.yml logs -f

  Check status:
    $COMPOSE_CMD -f docker-compose.yml -f docker-compose.integration.yml ps

  Stop services:
    $COMPOSE_CMD -f docker-compose.yml -f docker-compose.integration.yml down

  Verify integration:
    ./scripts/verify-integration.sh

${CYAN}Health Endpoints:${NC}
  Gateway: curl http://localhost:${GATEWAY_PORT:-18789}/health

${YELLOW}Security Notes:${NC}
  - All agents run in sandboxed containers
  - Seccomp profile active for syscall filtering
  - File operations go through Guardian FUSE
  - Non-root user (1000:1000) for all processes

EOF
}

cleanup_on_error() {
    log_error "Deployment failed!"
    log_info "Cleaning up..."

    cd "${PROJECT_ROOT}"
    $COMPOSE_CMD -f "${COMPOSE_BASE}" -f "${COMPOSE_INTEGRATION}" down --remove-orphans 2>/dev/null || true

    log_info "To retry, fix the issue and run: ./scripts/deploy.sh"
    exit 1
}

# ============================================================================
# Main Execution
# ============================================================================

main() {
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --skip-build)
                SKIP_BUILD=true
                shift
                ;;
            --services-only)
                SERVICES_ONLY=true
                shift
                ;;
            --verbose)
                VERBOSE=true
                set -x
                shift
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done

    echo -e "${BOLD}${BLUE}"
    echo "============================================"
    echo "  Guardian-OpenClaw Deployment"
    echo "  Sprint 4 - Production Deployment"
    echo "============================================"
    echo -e "${NC}"

    log_info "Project root: ${PROJECT_ROOT}"
    log_info "Started at: $(date)"

    # Set up error trap
    trap cleanup_on_error ERR

    # Run deployment steps
    check_prerequisites
    create_network
    create_volumes
    build_guardian_agent
    start_guardian_services
    wait_for_fuse_mount
    start_openclaw_integration
    run_health_checks
    show_deployment_info

    log_success "Deployment completed at: $(date)"
}

# Run main function
main "$@"
