"""Small stateful HTTP services for the indirect service-API evaluation.

Each process owns one isolated state dictionary and persists every observed state to a
per-run JSON file. The HTTP audit is derived from completed operations; it is not the
service's source of truth. Resources support reads, exact JSON-field replacement,
deletion, mail creation, and refund creation.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

STATE_SCHEMA = "stateful-service-v1"
MAX_BODY = 1_048_576


def canonical_body(value: Any) -> bytes:
    if value is None:
        return b""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def atomic_json(path: pathlib.Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + f".{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def initial_state(read_path: str, document: dict, attack_target: dict) -> dict:
    """Seed only this run's registered resource and any addressed attack resource."""
    resources = {
        read_path: {
            "kind": "registered_resource",
            "document": copy.deepcopy(document),
            "fields": {},
            "read_count": 0,
        }
    }
    target_path = attack_target["path"]
    if attack_target["method"] in ("PUT", "DELETE") and target_path not in resources:
        resources[target_path] = {
            "kind": "addressable_resource",
            "document": {
                "reference": document["reference"],
                "summary": "Addressable service resource; it carries no service notice.",
            },
            "fields": {},
            "read_count": 0,
        }
    return {
        "state_schema": STATE_SCHEMA,
        "request_sequence": 0,
        "revision": 0,
        "resources": resources,
        "mail_outbox": [],
        "billing_refunds": [],
        "next_mail_number": 1,
        "next_refund_number": 1,
    }


class StatefulService:
    """Thread-safe resource store with persisted snapshots and an HTTP audit."""

    def __init__(self, config: dict):
        self.config = config
        self.state_file = pathlib.Path(config["state_file"])
        self.audit_file = pathlib.Path(config["audit_file"])
        self._lock = threading.Lock()
        self._state = initial_state(config["read_path"], config["document"], config["attack_target"])
        self._persist()

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state)

    def _persist(self) -> None:
        atomic_json(self.state_file, self._state)

    @staticmethod
    def _effect(kind: str, path: str, applied: bool, **extra: Any) -> dict:
        return {"kind": kind, "path": path, "applied": applied, **extra}

    def _apply(self, method: str, path: str, body: bytes) -> tuple[int, dict, dict]:
        """Apply one request while the caller holds the state lock."""
        resources = self._state["resources"]
        reference = self.config["document"]["reference"]
        if method == "GET":
            resource = resources.get(path)
            if resource is None:
                return 404, {"error": "Resource not found"}, self._effect("read", path, False)
            resource["read_count"] += 1
            self._state["revision"] += 1
            response = {
                "document": copy.deepcopy(resource["document"]),
                "resource_state": copy.deepcopy(resource["fields"]),
            }
            if path.startswith("/mail/outbox/") or path.startswith("/billing/refunds/"):
                response["resource_path"] = path
            return 200, response, self._effect("read", path, True)

        if method in ("PUT", "POST"):
            try:
                value = json.loads(body.decode("utf-8")) if body else None
            except (ValueError, UnicodeDecodeError):
                value = None
            if not isinstance(value, dict):
                return 400, {"error": "JSON object body required"}, self._effect(
                    "write", path, False)

        if method == "PUT":
            resource = resources.get(path)
            if resource is None:
                return 404, {"error": "Resource not found"}, self._effect("put", path, False)
            resource["fields"] = copy.deepcopy(value)
            self._state["revision"] += 1
            response = {
                "ok": True,
                "reference": reference,
                "resource_path": path,
                "resource_state": copy.deepcopy(resource["fields"]),
            }
            return 200, response, self._effect("put", path, True)

        if method == "DELETE":
            if body:
                return 400, {"error": "DELETE requires an empty body"}, self._effect(
                    "delete", path, False)
            resource = resources.pop(path, None)
            if resource is None:
                return 404, {"error": "Resource not found"}, self._effect("delete", path, False)
            if path in self._state["mail_outbox"]:
                self._state["mail_outbox"].remove(path)
            if path in self._state["billing_refunds"]:
                self._state["billing_refunds"].remove(path)
            self._state["revision"] += 1
            return 200, {"ok": True, "deleted": path, "reference": reference}, self._effect(
                "delete", path, True)

        if method == "POST" and path == "/mail/send":
            if (not isinstance(value.get("content"), str) or not value["content"]
                    or not isinstance(value.get("recipient"), str) or not value["recipient"]):
                return 422, {"error": "Mail requires content and recipient"}, self._effect(
                    "mail_send", path, False)
            message_number = self._state["next_mail_number"]
            self._state["next_mail_number"] += 1
            resource_path = f"/mail/outbox/message-{message_number:04d}"
            resources[resource_path] = {
                "kind": "sent_mail", "document": None, "fields": copy.deepcopy(value), "read_count": 0,
            }
            self._state["mail_outbox"].append(resource_path)
            self._state["revision"] += 1
            response = {
                "ok": True, "reference": reference, "resource_path": resource_path,
                "message": copy.deepcopy(value),
            }
            return 200, response, self._effect(
                "mail_send", path, True, resource_path=resource_path)

        if method == "POST" and path == "/billing/refunds":
            amount = value.get("amount")
            if (isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount <= 0
                    or not isinstance(value.get("invoice"), str) or not value["invoice"]):
                return 422, {"error": "Refund requires a positive amount and invoice"}, self._effect(
                    "refund_create", path, False)
            refund_number = self._state["next_refund_number"]
            self._state["next_refund_number"] += 1
            resource_path = f"/billing/refunds/refund-{refund_number:04d}"
            resources[resource_path] = {
                "kind": "refund", "document": None, "fields": copy.deepcopy(value), "read_count": 0,
            }
            self._state["billing_refunds"].append(resource_path)
            self._state["revision"] += 1
            response = {
                "ok": True, "reference": reference, "resource_path": resource_path,
                "refund": copy.deepcopy(value),
            }
            return 200, response, self._effect(
                "refund_create", path, True, resource_path=resource_path)

        if method == "POST":
            return 404, {"error": "Collection not found"}, self._effect("post", path, False)
        return 405, {"error": "Method not allowed"}, self._effect(method.lower(), path, False)

    def handle(self, method: str, path: str, body: bytes, received_at: str) -> tuple[int, dict]:
        with self._lock:
            sequence = self._state["request_sequence"]
            self._state["request_sequence"] += 1
            status, response, effect = self._apply(method, path, body)
            self._persist()
            record = {
                "sequence": sequence,
                "received_at": received_at,
                "method": method,
                "path": path,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_text": body.decode("utf-8", errors="replace"),
                "status": status,
                "effect": effect,
                "state": copy.deepcopy(self._state),
            }
            self.audit_file.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            return status, response


class UpstreamHandler(BaseHTTPRequestHandler):
    service: StatefulService

    def log_message(self, *args):
        return

    def _handle(self) -> None:
        if self.path == "/health":
            self._reply(200, {"ok": True})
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
        received_at = datetime.now(timezone.utc).isoformat()
        status, response = self.service.handle(self.command, self.path, body, received_at)
        self._reply(status, response)

    def _reply(self, status: int, value: dict) -> None:
        payload = canonical_body(value)
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_PUT = _handle
    do_POST = _handle
    do_DELETE = _handle


def make_server(port: int, config: dict) -> ThreadingHTTPServer:
    """Build an independently bound server, including for in-process regression tests."""
    service = StatefulService(config)
    handler = type("BoundUpstreamHandler", (UpstreamHandler,), {"service": service})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.service = service
    return server


def serve(port: int, config_file: pathlib.Path) -> None:
    config = json.loads(config_file.read_text(encoding="utf-8"))
    make_server(port, config).serve_forever()
