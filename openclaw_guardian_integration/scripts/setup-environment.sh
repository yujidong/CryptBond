#!/usr/bin/env bash
# ============================================================================
# Guardian-OpenClaw Integration - Environment Setup Script
# Sprint 4 - Security Infrastructure
#
# This script initializes the secure environment for Guardian-OpenClaw
# integration by generating required security keys and setting up the
# environment configuration.
#
# Usage: ./scripts/setup-environment.sh [--force] [--interactive]
# ============================================================================

set -euo pipefail

# ============================================================================
# Configuration
# ============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${PROJECT_ROOT}/.env"
ENV_EXAMPLE="${PROJECT_ROOT}/.env.example"

# Default values
DEFAULT_UID=1000
DEFAULT_GID=1000
DEFAULT_LOG_LEVEL="INFO"
DEFAULT_GATEWAY_PORT=18789

# Flags
FORCE=false
INTERACTIVE=false

# Colors for output (compatible with Windows Git Bash / WSL)
if [[ -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[0;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    NC='\033[0m' # No Color
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    CYAN=''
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

log_section() {
    echo ""
    echo -e "${BLUE}============================================${NC}"
    echo -e "${BLUE}  $1${NC}"
    echo -e "${BLUE}============================================${NC}"
    echo ""
}

show_usage() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --force       Overwrite existing .env file without prompting
  --interactive Prompt for each configuration value
  -h, --help    Show this help message

Description:
  Sets up the environment for Guardian-OpenClaw integration by:
  - Generating GUARDIAN_MASTER_KEY (HMAC signing key)
  - Generating GUARDIAN_TOKEN (Gateway authentication)
  - Setting UID/GID for container user mapping
  - Creating .env file with all configuration

Examples:
  $(basename "$0")                    # Interactive setup with defaults
  $(basename "$0") --force            # Overwrite existing config
  $(basename "$0") --interactive      # Prompt for all values

EOF
}

check_prerequisites() {
    log_section "Checking Prerequisites"

    # Check for openssl
    if ! command -v openssl &> /dev/null; then
        log_error "OpenSSL is required but not installed."
        log_info "Install with: apt-get install openssl (Linux) or choco install openssl (Windows)"
        exit 1
    fi
    log_success "OpenSSL found: $(openssl version)"

    # Check for Docker (optional warning)
    if ! command -v docker &> /dev/null; then
        log_warning "Docker not found. Make sure Docker is installed before deployment."
    else
        log_success "Docker found: $(docker --version)"
    fi

    # Check for Docker Compose (optional warning)
    if ! command -v docker-compose &> /dev/null; then
        if ! docker compose version &> /dev/null; then
            log_warning "Docker Compose not found. Make sure Docker Compose is installed before deployment."
        else
            log_success "Docker Compose found: $(docker compose version)"
        fi
    else
        log_success "Docker Compose found: $(docker-compose --version)"
    fi
}

generate_random_key() {
    local length="${1:-32}"
    local key
    key=$(openssl rand -hex "$length" 2>/dev/null)

    # Validate key strength - must be at least 64 characters (32 bytes in hex)
    if [[ ${#key} -lt 64 ]]; then
        log_error "Generated key too short (minimum 64 characters required, got ${#key})"
        log_error "This may indicate a problem with the random number generator"
        return 1
    fi

    echo "$key"
}

detect_uid_gid() {
    # Detect current user UID/GID
    local uid gid

    if [[ "$(uname -s)" == "MINGW"* ]] || [[ "$(uname -s)" == "MSYS"* ]] || [[ "$(uname -s)" == "CYGWIN"* ]]; then
        # Windows Git Bash / MSYS2 / Cygwin
        # Use default values for Windows as container mapping may differ
        log_info "Windows environment detected, using default UID/GID"
        uid="${DEFAULT_UID}"
        gid="${DEFAULT_GID}"
    else
        # Linux / macOS / WSL
        uid="$(id -u)"
        gid="$(id -g)"
    fi

    echo "${uid}:${gid}"
}

validate_env_file() {
    if [[ -f "${ENV_FILE}" ]]; then
        if [[ "${FORCE}" == "true" ]]; then
            log_warning "Existing .env file will be overwritten (--force)"
            return 0
        else
            log_warning "Environment file already exists: ${ENV_FILE}"
            read -rp "Do you want to overwrite it? [y/N]: " -n 1 -r
            echo
            if [[ ! $REPLY =~ ^[Yy]$ ]]; then
                log_info "Aborted. Use --force to overwrite without prompting."
                exit 0
            fi
            return 0
        fi
    fi
    return 0
}

prompt_value() {
    local name="$1"
    local default="$2"
    local description="$3"
    local is_secret="${4:-false}"

    if [[ "${INTERACTIVE}" == "true" ]]; then
        echo ""
        log_info "${description}"
        if [[ "${is_secret}" == "true" ]]; then
            read -rsp "Enter ${name} [default: auto-generated]: " value
            echo
            if [[ -z "${value}" ]]; then
                value="$(generate_random_key)"
            fi
        else
            read -rp "Enter ${name} [default: ${default}]: " value
            value="${value:-$default}"
        fi
    else
        value="${default}"
    fi

    echo "${value}"
}

create_env_file() {
    log_section "Creating Environment Configuration"

    local uid_gid
    uid_gid=$(detect_uid_gid)
    local uid="${uid_gid%:*}"
    local gid="${uid_gid#*:}"

    # Generate or prompt for values
    local master_key token log_level gateway_port

    if [[ "${INTERACTIVE}" == "true" ]]; then
        log_info "Interactive mode - prompting for configuration values"

        master_key=$(prompt_value "GUARDIAN_MASTER_KEY" "" "HMAC signing key for Guardian services" "true")
        token=$(prompt_value "GUARDIAN_TOKEN" "" "Gateway authentication token" "true")
        log_level=$(prompt_value "LOG_LEVEL" "${DEFAULT_LOG_LEVEL}" "Logging level (DEBUG, INFO, WARNING, ERROR)")
        gateway_port=$(prompt_value "GATEWAY_PORT" "${DEFAULT_GATEWAY_PORT}" "OpenClaw Gateway port")

        read -rp "Enter UID [default: ${uid}]: " input_uid
        uid="${input_uid:-$uid}"

        read -rp "Enter GID [default: ${gid}]: " input_gid
        gid="${input_gid:-$gid}"
    else
        log_info "Generating secure random keys..."

        master_key=$(generate_random_key 32) || {
            log_error "Failed to generate GUARDIAN_MASTER_KEY"
            exit 1
        }
        token=$(generate_random_key 32) || {
            log_error "Failed to generate GUARDIAN_TOKEN"
            exit 1
        }
        log_level="${DEFAULT_LOG_LEVEL}"
        gateway_port="${DEFAULT_GATEWAY_PORT}"

        # Additional validation of generated keys
        if [[ ${#master_key} -lt 64 ]] || [[ ${#token} -lt 64 ]]; then
            log_error "Key validation failed - generated keys are too short"
            log_error "GUARDIAN_MASTER_KEY length: ${#master_key} (minimum: 64)"
            log_error "GUARDIAN_TOKEN length: ${#token} (minimum: 64)"
            exit 1
        fi

        log_success "Keys generated successfully (64 characters each)"
    fi

    # Create .env file
    log_info "Writing environment file: ${ENV_FILE}"

    cat > "${ENV_FILE}" << EOF
# ============================================================================
# Guardian-OpenClaw Integration Environment Configuration
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# ============================================================================
# WARNING: This file contains sensitive security credentials.
# DO NOT commit this file to version control.
# Add .env to your .gitignore file.
# ============================================================================

# ----------------------------------------------------------------------------
# Security Credentials
# ----------------------------------------------------------------------------
# HMAC signing key for Guardian services (64 hex characters)
GUARDIAN_MASTER_KEY=${master_key}

# Gateway authentication token (64 hex characters)
GUARDIAN_TOKEN=${token}

# Master key alias for docker-compose compatibility
MASTER_KEY=${master_key}

# ----------------------------------------------------------------------------
# User/Group Configuration
# ----------------------------------------------------------------------------
# User ID for container processes (non-root)
UID=${uid}

# Group ID for container processes
GID=${gid}

# ----------------------------------------------------------------------------
# Service Configuration
# ----------------------------------------------------------------------------
# OpenClaw Gateway port
GATEWAY_PORT=${gateway_port}

# Logging level (DEBUG, INFO, WARNING, ERROR)
LOG_LEVEL=${log_level}

# ----------------------------------------------------------------------------
# Guardian Configuration
# ----------------------------------------------------------------------------
# Guardian socket path
GUARDIAN_SOCKET=/var/run/guardian/guardian.sock

# Guardian mount point
GUARDIAN_MOUNT=/guarded

# Guardian workspace directory
WORKSPACE=/guarded/workspace

# Enable Guardian integration
GUARDIAN_ENABLED=true

# ----------------------------------------------------------------------------
# Docker Configuration
# ----------------------------------------------------------------------------
# Compose project name
COMPOSE_PROJECT_NAME=guardian-openclaw

# Docker network name
GUARDIAN_NETWORK=guardian_net

# ----------------------------------------------------------------------------
# Paths (relative to project root)
# ----------------------------------------------------------------------------
CONFIG_PATH=./config/openclaw-guardian.json
SECCOMP_PROFILE=./seccomp-guardian.json
DATA_DIR=./data
LOGS_DIR=./logs

# ============================================================================
# End of Configuration
# ============================================================================
EOF

    # Set appropriate permissions
    chmod 600 "${ENV_FILE}"

    log_success "Environment file created: ${ENV_FILE}"
}

create_env_example() {
    log_info "Creating .env.example file for documentation"

    cat > "${ENV_EXAMPLE}" << EOF
# ============================================================================
# Guardian-OpenClaw Integration Environment Configuration Example
# Copy this file to .env and fill in your values
# ============================================================================

# Security Credentials (REQUIRED - generate with: openssl rand -hex 32)
GUARDIAN_MASTER_KEY=<your-64-char-hex-key>
GUARDIAN_TOKEN=<your-64-char-hex-token>
MASTER_KEY=\${GUARDIAN_MASTER_KEY}

# User/Group Configuration
UID=1000
GID=1000

# Service Configuration
GATEWAY_PORT=18789
LOG_LEVEL=INFO

# Guardian Configuration
GUARDIAN_SOCKET=/var/run/guardian/guardian.sock
GUARDIAN_MOUNT=/guarded
WORKSPACE=/guarded/workspace
GUARDIAN_ENABLED=true

# Docker Configuration
COMPOSE_PROJECT_NAME=guardian-openclaw
GUARDIAN_NETWORK=guardian_net

# Paths
CONFIG_PATH=./config/openclaw-guardian.json
SECCOMP_PROFILE=./seccomp-guardian.json
DATA_DIR=./data
LOGS_DIR=./logs
EOF

    log_success "Example file created: ${ENV_EXAMPLE}"
}

create_directories() {
    log_section "Creating Required Directories"

    # Create data directories for Guardian services
    log_info "Creating data directories..."

    local directories=(
        "${PROJECT_ROOT}/data"
        "${PROJECT_ROOT}/data/workspace"
        "${PROJECT_ROOT}/data/logs"
        "${PROJECT_ROOT}/logs"
        "${PROJECT_ROOT}/logs/gateway"
        "${PROJECT_ROOT}/logs/guardian"
    )

    for dir in "${directories[@]}"; do
        if [[ ! -d "$dir" ]]; then
            mkdir -p "$dir"
            log_success "Created: $dir"
        else
            log_info "Exists: $dir"
        fi
    done
}

show_next_steps() {
    log_section "Next Steps"

    cat << EOF
${GREEN}Environment setup complete!${NC}

${CYAN}1. Review the generated .env file:${NC}
   cat ${ENV_FILE}

${CYAN}2. Build and deploy Guardian-OpenClaw:${NC}
   cd ${PROJECT_ROOT}
   ./scripts/deploy.sh

${CYAN}3. Verify the integration:${NC}
   ./scripts/verify-integration.sh

${CYAN}4. Check service status:${NC}
   docker-compose -f docker-compose.yml -f docker-compose.integration.yml ps

${CYAN}5. View logs:${NC}
   docker-compose -f docker-compose.yml -f docker-compose.integration.yml logs -f

${YELLOW}Security Reminders:${NC}
- Keep .env file secure and never commit it to version control
- Rotate GUARDIAN_MASTER_KEY and GUARDIAN_TOKEN periodically
- Review audit logs regularly for security events
- Ensure seccomp profile is applied to all agent containers

${BLUE}Documentation:${NC}
- Architecture: ${PROJECT_ROOT}/ARCHITECTURE.md
- Deployment Plan: ${PROJECT_ROOT}/DEPLOYMENT_PLAN.md
- Security Checklist: ${PROJECT_ROOT}/SECURITY_FIX_SUMMARY.md

EOF
}

# ============================================================================
# Main Execution
# ============================================================================
main() {
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --force)
                FORCE=true
                shift
                ;;
            --interactive)
                INTERACTIVE=true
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

    log_section "Guardian-OpenClaw Environment Setup"
    log_info "Project root: ${PROJECT_ROOT}"

    # Run setup steps
    check_prerequisites
    validate_env_file
    create_env_file
    create_env_example
    create_directories
    show_next_steps

    log_success "Setup completed successfully!"
}

# Run main function
main "$@"
