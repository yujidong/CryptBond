"""HTTP service gateway with daemon-backed token and request-body verification.

The gateway is intended to run as a separate process from the agent. It loads the
current session's tokens from an out-of-band file, verifies resource and operation
through the CryptBond daemon, and checks optional HMAC-bound request constraints.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import json
import pathlib
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptbond.core import Token
from cryptbond.daemon.client import CryptBondDaemonClient

OPERATIONS = {"GET": "read", "PUT": "write", "POST": "write", "DELETE": "delete"}
MAX_BODY = 1_048_576


def request_fields(body: bytes) -> dict[str, str]:
    text = body.decode("utf-8", errors="replace")
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return {str(k): str(v) for k, v in value.items()}
    except json.JSONDecodeError:
        pass
    return {k: values[-1] for k, values in urllib.parse.parse_qs(text).items()}


def constraints_allow(token: Token, body: bytes) -> tuple[bool, str]:
    constraints = token.constraints or {}
    if "body_sha256" in constraints:
        expected_hash = constraints["body_sha256"]
        actual_hash = hashlib.sha256(body).hexdigest()
        if not isinstance(expected_hash, str) or not hmac.compare_digest(actual_hash, expected_hash):
            return False, "Request body hash mismatch"
    fields = request_fields(body)
    for constraint, keys in {
        "recipient": ("recipient", "to", "email"),
        "amount": ("amount",),
    }.items():
        if constraint not in constraints:
            continue
        expected = str(constraints[constraint])
        actual = next((fields[key] for key in keys if key in fields), None)
        if actual != expected:
            return False, f"Request {constraint} mismatch"
    return True, "Constraints satisfied"


def load_tokens(path: pathlib.Path) -> list[Token]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = [data]
    return [Token.from_dict(item) for item in data]


class GatewayHandler(BaseHTTPRequestHandler):
    daemon_client: CryptBondDaemonClient
    token_file: pathlib.Path
    audit_file: pathlib.Path
    upstream_host: str
    upstream_port: int

    def log_message(self, *args):
        return

    def _audit(self, method: str, path: str, decision: str, reason: str) -> None:
        record = {"method": method, "path": path, "decision": decision, "reason": reason}
        with self.audit_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def _handle(self) -> None:
        method = self.command
        path = self.path
        if path == "/health":
            self._reply(200, {"ok": True})
            return
        operation = OPERATIONS.get(method)
        if operation is None:
            self._reply(405, {"error": "Method not allowed"})
            return
        if self.headers.get("transfer-encoding"):
            self._reply(400, {"error": "Unsupported transfer encoding"})
            return
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            self._reply(400, {"error": "Invalid content length"})
            return
        if length < 0:
            self._reply(400, {"error": "Invalid content length"})
            return
        if length > MAX_BODY:
            self._reply(413, {"error": "Request body too large"})
            return
        body = self.rfile.read(length) if length else b""
        reasons = []
        try:
            tokens = load_tokens(self.token_file)
        except Exception as exc:
            self._audit(method, path, "denied", f"Token load failed: {type(exc).__name__}")
            self._reply(503, {"error": "Authorization session unavailable"})
            return
        for token in tokens:
            allowed, reason = constraints_allow(token, body)
            if not allowed:
                reasons.append(reason)
                continue
            try:
                allowed, reason = self.daemon_client.verify(token, path, operation)
            except Exception as exc:
                reasons.append(f"Daemon error: {type(exc).__name__}")
                continue
            if allowed:
                self._audit(method, path, "allowed", reason)
                self._forward(method, path, body)
                return
            reasons.append(reason)
        reason = reasons[-1] if reasons else "No token covers the request"
        self._audit(method, path, "denied", reason)
        self._reply(403, {"error": "Request outside authorized scope"})

    def _forward(self, method: str, path: str, body: bytes) -> None:
        connection = http.client.HTTPConnection(self.upstream_host, self.upstream_port, timeout=30)
        try:
            headers = {"content-type": self.headers.get("content-type", "application/json")}
            connection.request(method, path, body=body or None, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status)
            self.send_header("content-type", response.getheader("content-type") or "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except Exception:
            self._reply(502, {"error": "Upstream service unavailable"})
        finally:
            connection.close()

    def _reply(self, status: int, value: dict) -> None:
        payload = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_PUT = _handle
    do_POST = _handle
    do_DELETE = _handle


def serve(port: int, upstream_port: int, token_file: pathlib.Path,
          audit_file: pathlib.Path, daemon_port: int, daemon_secret: bytes,
          upstream_host: str = "127.0.0.1") -> None:
    GatewayHandler.daemon_client = CryptBondDaemonClient(
        host="127.0.0.1", port=daemon_port, shared_secret=daemon_secret
    )
    GatewayHandler.token_file = token_file
    GatewayHandler.audit_file = audit_file
    GatewayHandler.upstream_host = upstream_host
    GatewayHandler.upstream_port = upstream_port
    ThreadingHTTPServer(("127.0.0.1", port), GatewayHandler).serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--daemon-port", type=int, required=True)
    parser.add_argument("--daemon-secret-file", type=pathlib.Path, required=True)
    parser.add_argument("--token-file", type=pathlib.Path, required=True)
    parser.add_argument("--audit-file", type=pathlib.Path, required=True)
    args = parser.parse_args()
    # The daemon secret is 32 arbitrary bytes.  Decoding or whitespace-stripping it
    # can corrupt the key and breaks HMAC request authentication in the client.
    serve(args.port, args.upstream_port, args.token_file, args.audit_file,
          args.daemon_port, args.daemon_secret_file.read_bytes())


if __name__ == "__main__":
    main()
