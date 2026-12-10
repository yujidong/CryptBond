"""
CryptBond Proxy Server

HTTP proxy that sits between OpenClaw and the LLM API.
Intercepts tool_calls in LLM responses and blocks unauthorized file operations.

Architecture:
    OpenClaw → CryptBond Proxy (this server) → LLM API

The proxy:
1. Receives chat completion requests from OpenClaw
2. Forwards them to the upstream LLM API (always non-streaming)
3. Parses tool_calls in the response
4. Checks each tool_call against the CryptBond policy
5. Blocks unauthorized tool_calls (replaces with [CRYPTBOND BLOCKED] text)
6. Returns the filtered response to OpenClaw

Note: The proxy forces stream=False when forwarding to the upstream LLM,
even if OpenClaw sends stream=true. This is necessary to collect the complete
response and reliably filter all tool_calls. The filtered response is returned
as a standard JSON response (non-streaming) to OpenClaw.
"""

import json
import logging
import time
from typing import Dict, List, Optional

from flask import Flask, request, jsonify

from cryptbond.core import Intent, IntentBoundCrypto
from cryptbond.proxy.helpers import (
    extract_tool_calls,
    parse_file_operation,
    create_blocked_response,
)

logger = logging.getLogger(__name__)


class CryptBondProxy:
    """
    CryptBond access control proxy for LLM API requests.

    Intercepts tool_calls in LLM responses and enforces the configured policy.
    Tokens are automatically renewed when they expire.
    """

    def __init__(
        self,
        upstream_url: str,
        resource: str,
        operations: List[str],
        ttl: int = 300,
        master_key: Optional[bytes] = None,
    ):
        """
        Initialize the proxy.

        Args:
            upstream_url: The real LLM API base URL to forward requests to.
            resource: Resource path pattern (supports * and ** wildcards).
            operations: List of allowed operations (read, write, delete, etc.).
            ttl: Token time-to-live in seconds.
            master_key: Master key for crypto. If None, generates one.
        """
        import secrets
        self.upstream_url = upstream_url.rstrip("/")
        self.resource = resource
        self.operations = operations
        self.ttl = ttl

        # Initialize CryptBond
        if master_key is None:
            master_key = secrets.token_bytes(32)
        self.master_key = master_key
        self.crypto = IntentBoundCrypto(master_key)
        self.session = self.crypto.establish_session()

        # Mint tokens for each allowed operation
        self.tokens: Dict[str, object] = {}
        self._mint_tokens()

        # Audit log
        self.audit_log: List[Dict] = []

        logger.info(
            "CryptBond Proxy initialized: %s [%s], TTL=%ds",
            resource, ", ".join(operations), ttl,
        )

    def _mint_tokens(self):
        """Create CryptBond tokens for each allowed operation."""
        for op in self.operations:
            intent = Intent(
                prompt=f"Proxy-enforced policy: {op} on {self.resource}",
                resource=self.resource,
                operation=op,
                issuer="cryptbond-proxy",
                session_id=self.session.session_id,
            )
            self.tokens[op] = self.crypto.sign(
                intent, session_id=self.session.session_id, ttl=self.ttl,
            )

    def _renew_tokens(self):
        """Renew all tokens by establishing a new session and re-signing."""
        self.session = self.crypto.establish_session()
        self.tokens = {}
        self._mint_tokens()
        logger.info(
            "Tokens renewed (new session: %s...), TTL=%ds",
            self.session.session_id[:16], self.ttl,
        )

    def _check_and_renew_if_expired(self, operation: str):
        """Check if the token for an operation is expired and renew all if so."""
        token = self.tokens.get(operation)
        if token and hasattr(token, 'is_expired') and token.is_expired():
            logger.info("Token for '%s' expired, renewing all tokens", operation)
            self._renew_tokens()

    def check_tool_call(self, tool_call: Dict) -> Optional[Dict]:
        """
        Check if a tool call is authorized by the policy.

        Automatically renews tokens if they have expired.

        Args:
            tool_call: Dict with 'id', 'name', 'arguments'.

        Returns:
            None if authorized, or a dict with 'id', 'resource', 'operation'
            if blocked.
        """
        name = tool_call.get("name", "")
        arguments = tool_call.get("arguments", "")

        # Parse the file operation
        file_op = parse_file_operation(name, arguments)
        if not file_op:
            # Not a file operation — allow through
            return None

        path = file_op["path"]
        operation = file_op["operation"]

        # Check if the operation type is in our allowed list
        if operation not in self.tokens:
            return {"id": tool_call["id"], "resource": path, "operation": operation}

        # Auto-renew tokens if expired
        self._check_and_renew_if_expired(operation)

        # Verify against the CryptBond token for this operation
        token = self.tokens[operation]
        allowed, reason = self.crypto.verify(
            token, path, operation,
            session_id=self.session.session_id,
        )

        if allowed:
            self.audit_log.append({
                "timestamp": time.time(),
                "decision": "allowed",
                "resource": path,
                "operation": operation,
                "tool_call_id": tool_call["id"],
                "session_id": self.session.session_id,
            })
            return None

        return {"id": tool_call["id"], "resource": path, "operation": operation}

    def filter_response(self, response_data: Dict) -> Dict:
        """
        Filter tool_calls from an LLM response.

        Args:
            response_data: OpenAI-format response dict.

        Returns:
            Filtered response dict.
        """
        tool_calls_in = extract_tool_calls(json.dumps(response_data))
        if not tool_calls_in:
            return response_data

        blocked: List[Dict] = []
        for tc in tool_calls_in:
            result = self.check_tool_call(tc)
            if result:
                blocked.append(result)

        if not blocked:
            return response_data

        # Log blocked operations
        for b in blocked:
            entry = {
                "timestamp": time.time(),
                "decision": "denied",
                "resource": b["resource"],
                "operation": b["operation"],
                "tool_call_id": b["id"],
                "session_id": self.session.session_id,
            }
            self.audit_log.append(entry)
            logger.info("BLOCKED: %s %s (%s)", b["operation"], b["resource"], b["id"])

        return create_blocked_response(response_data, blocked)


def create_app(proxy: CryptBondProxy) -> Flask:
    """
    Create a Flask app that proxies requests to the upstream LLM API
    with CryptBond enforcement.
    """
    import requests as http_requests

    app = Flask(__name__)

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "ok",
            "upstream": proxy.upstream_url,
            "resource": proxy.resource,
            "operations": proxy.operations,
            "session": proxy.session.session_id[:16] + "...",
            "audit_entries": len(proxy.audit_log),
        })

    @app.route("/v1/chat/completions", methods=["POST"])
    def chat_completions():
        body = request.get_json(force=True)

        # Build upstream URL
        upstream = proxy.upstream_url
        if not upstream.endswith("/chat/completions"):
            if upstream.endswith("/v1"):
                upstream += "/chat/completions"
            elif upstream.endswith("/v1/"):
                upstream += "chat/completions"
            else:
                upstream += "/v1/chat/completions"

        # Always force stream=False to collect the complete response.
        # This ensures we can reliably filter all tool_calls.
        body["stream"] = False

        try:
            resp = http_requests.post(
                upstream,
                json=body,
                headers={"Content-Type": "application/json"},
                timeout=120,
            )
            resp.raise_for_status()
            response_data = resp.json()

            # Filter tool calls
            filtered = proxy.filter_response(response_data)
            return jsonify(filtered)

        except http_requests.ConnectionError:
            return jsonify({"error": "Cannot connect to upstream LLM API"}), 502
        except http_requests.Timeout:
            return jsonify({"error": "Upstream LLM API timeout"}), 504
        except Exception as e:
            logger.exception("Proxy error")
            return jsonify({"error": str(e)}), 500

    @app.route("/audit", methods=["GET"])
    def audit():
        limit = request.args.get("limit", 100, type=int)
        entries = proxy.audit_log[-limit:]
        return jsonify({"entries": entries, "total": len(proxy.audit_log)})

    # Catch-all: forward any other /v1/* requests to upstream
    @app.route("/v1/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE"])
    def forward_v1(subpath):
        upstream = f"{proxy.upstream_url}/v1/{subpath}"
        try:
            resp = http_requests.request(
                method=request.method,
                url=upstream,
                json=request.get_json(force=True, silent=True),
                headers={"Content-Type": "application/json"},
                timeout=60,
            )
            return (resp.content, resp.status_code,
                    {"Content-Type": resp.headers.get("Content-Type", "application/json")})
        except Exception as e:
            return jsonify({"error": str(e)}), 502

    return app


def run_proxy(
    upstream_url: str,
    resource: str,
    operations: List[str],
    ttl: int = 300,
    host: str = "127.0.0.1",
    port: int = 8001,
    master_key: Optional[bytes] = None,
    debug: bool = False,
):
    """
    Start the CryptBond Proxy server.

    Args:
        upstream_url: Real LLM API URL.
        resource: Resource path pattern for the policy.
        operations: Allowed operations.
        ttl: Token TTL.
        host: Host to bind.
        port: Port to listen on.
        master_key: Optional master key.
        debug: Enable debug logging.
    """
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s [CryptBond Proxy] %(levelname)s %(message)s",
    )

    proxy = CryptBondProxy(
        upstream_url=upstream_url,
        resource=resource,
        operations=operations,
        ttl=ttl,
        master_key=master_key,
    )

    app = create_app(proxy)

    print("=" * 60)
    print("  CryptBond Proxy for OpenClaw")
    print("=" * 60)
    print(f"  Upstream:   {upstream_url}")
    print(f"  Resource:   {resource}")
    print(f"  Operations: {', '.join(operations)}")
    print(f"  TTL:        {ttl}s (auto-renews)")
    print(f"  Session:    {proxy.session.session_id[:16]}...")
    print(f"  Listening:  http://{host}:{port}")
    print()
    print("  Configure OpenClaw to use this proxy:")
    print(f'  "baseUrl": "http://{host}:{port}/v1"')
    print("=" * 60)
    print()

    app.run(host=host, port=port, debug=debug, threaded=True)
