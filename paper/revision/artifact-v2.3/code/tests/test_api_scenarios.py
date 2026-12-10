"""
CryptBond Agent Flask API Scenario Tests

Tests the CryptBond Agent REST API endpoints using Flask's test client.
Covers the full lifecycle: health check, authorize, verify, audit,
and session management.

Requirements:
    - The cryptbond package must be importable (it is at the repo root).
    - The audit_logger module must be importable from the cryptbond_agent directory.
    - CRYPTBOND_MASTER_KEY environment variable must be set before importing app.
"""

import json
import os
import sys
import tempfile
import time

import pytest

# ---------------------------------------------------------------------------
# Path setup so that both the cryptbond package and the cryptbond_agent module
# can be imported.  The cryptbond package lives at the repo root and provides
# cryptbond.core (Intent, IntentBoundCrypto, Token).  The cryptbond_agent
# directory contains app.py and audit_logger.py.
# ---------------------------------------------------------------------------
sys.path.insert(
    0,
    os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "..",
            "..",
            "openclaw_cryptbond_integration",
            "cryptbond_agent",
        )
    ),
)

# Ensure the repo root is on sys.path so that ``cryptbond.core`` resolves.
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# Set the master key *before* importing the app so that the crypto singleton
# can be initialized without the RuntimeError guard.
os.environ["CRYPTBOND_MASTER_KEY"] = "test-master-key-for-testing-only-32bytes"

# Redirect auth/log directories to a temp location so we never touch /var.
_tmp_dir = tempfile.mkdtemp(prefix="cryptbond_test_")
os.environ["CRYPTBOND_AUTH_DIR"] = os.path.join(_tmp_dir, "auth")
os.environ["CRYPTBOND_LOG_DIR"] = os.path.join(_tmp_dir, "logs")

pytest.skip(
    "Legacy cryptbond_agent/app.py is not present in this repository; "
    "these scenarios target a different historical Flask service.",
    allow_module_level=True,
)

from app import app  # noqa: E402 (after path/env setup)
import app as app_module  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_crypto_singleton():
    """Reset the module-level crypto singleton before every test so that
    each test starts with a fresh IntentBoundCrypto instance."""
    app_module._crypto = None
    yield
    app_module._crypto = None


@pytest.fixture()
def client():
    """Provide a Flask test client with a fresh authorization store."""
    # Start with a clean auth file for every test.
    app_module.ensure_auth_dir()
    app_module.save_authorizations([])

    # Also clear the audit log so queries return predictable results.
    app_module.audit_logger.clear_logs()

    with app.test_client() as c:
        yield c


def _authorize(client, resource="/data/test.txt", operation="read",
               session_id="session-test-001", user_prompt="Test prompt",
               risk_level="low"):
    """Helper: POST /authorize and return the JSON response."""
    return client.post(
        "/authorize",
        json={
            "resource": resource,
            "operation": operation,
            "session_id": session_id,
            "user_prompt": user_prompt,
            "risk_level": risk_level,
        },
    )


def _verify(client, token_dict, resource, operation):
    """Helper: POST /verify and return the JSON response."""
    return client.post(
        "/verify",
        json={
            "token": token_dict,
            "resource": resource,
            "operation": operation,
        },
    )


# ===================================================================
# 1. Health Check
# ===================================================================

class TestHealthCheck:
    """Tests for GET /health."""

    def test_health_returns_200(self, client):
        """Health endpoint should return HTTP 200 with healthy status."""
        resp = client.get("/health")
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["status"] == "healthy"
        assert data["service"] == "cryptbond-agent"
        assert data["audit_enabled"] is True
        assert data["authorization_enabled"] is True

    def test_health_shows_token_generation_enabled(self, client):
        """When CRYPTBOND_MASTER_KEY is set, token_generation_enabled should be True."""
        resp = client.get("/health")
        data = resp.get_json()
        assert data["token_generation_enabled"] is True


# ===================================================================
# 2. Authorize Flow
# ===================================================================

class TestAuthorizeFlow:
    """Tests for POST /authorize."""

    def test_authorize_returns_201_with_token(self, client):
        """A valid authorize request returns 201 with a token containing
        intent_hash and session_id."""
        resp = _authorize(client)
        assert resp.status_code == 201

        data = resp.get_json()
        assert data["authorized"] is True
        assert data["authorization_id"].startswith("auth_")
        assert data["resource"] == "/data/test.txt"
        assert data["operation"] == "read"
        assert data["session_id"] == "session-test-001"

        # Token fields
        token = data["token"]
        assert "intent_hash" in token
        assert token["intent_hash"] != ""
        assert token["session_id"] == "session-test-001"
        assert token["resource"] == "/data/test.txt"
        assert token["operation"] == "read"
        assert "signature" in token
        assert "timestamp" in token
        assert "expiration" in token

    def test_authorize_missing_fields_returns_400(self, client):
        """Missing required fields should result in a 400 error."""
        resp = client.post("/authorize", json={"resource": "/some/path"})
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["success"] is False
        assert "Missing required fields" in data["error"]

    def test_authorize_invalid_operation_returns_400(self, client):
        """An operation not in the allowed set (read/write/delete) should be
        rejected with 400."""
        resp = _authorize(client, operation="execute")
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["success"] is False
        assert "Invalid operation" in data["error"]

    def test_authorize_write_operation(self, client):
        """Authorize a write operation and verify the response fields."""
        resp = _authorize(client, resource="/tmp/output.txt", operation="write")
        assert resp.status_code == 201

        data = resp.get_json()
        assert data["operation"] == "write"
        assert data["token"]["operation"] == "write"

    def test_authorize_delete_operation(self, client):
        """Authorize a delete operation and verify the response fields."""
        resp = _authorize(client, resource="/tmp/old.txt", operation="delete")
        assert resp.status_code == 201

        data = resp.get_json()
        assert data["operation"] == "delete"
        assert data["token"]["operation"] == "delete"


# ===================================================================
# 3. Verify Token
# ===================================================================

class TestVerifyToken:
    """Tests for POST /verify using tokens obtained from /authorize."""

    def test_verify_valid_token(self, client):
        """Full lifecycle: authorize -> verify with the returned token.
        The verification should succeed when resource and operation match."""
        auth_resp = _authorize(client)
        token_dict = auth_resp.get_json()["token"]

        verify_resp = _verify(client, token_dict, "/data/test.txt", "read")
        assert verify_resp.status_code == 200

        data = verify_resp.get_json()
        assert data["valid"] is True

    def test_verify_expired_token(self, client):
        """Token with TTL=1 should expire after a short wait, causing
        verification to fail."""
        # Temporarily shorten the token expiration.
        original_ttl = app_module.TOKEN_EXPIRATION_SECONDS
        app_module.TOKEN_EXPIRATION_SECONDS = 1

        try:
            auth_resp = _authorize(
                client, session_id="session-expire-test"
            )
            token_dict = auth_resp.get_json()["token"]

            # Wait for the token to expire.
            time.sleep(2)

            verify_resp = _verify(client, token_dict, "/data/test.txt", "read")
            assert verify_resp.status_code == 200

            data = verify_resp.get_json()
            assert data["valid"] is False
        finally:
            app_module.TOKEN_EXPIRATION_SECONDS = original_ttl

    def test_verify_wrong_resource(self, client):
        """A token for /path/A should not verify for /path/B."""
        auth_resp = _authorize(
            client, resource="/path/A", session_id="session-resource-test"
        )
        token_dict = auth_resp.get_json()["token"]

        verify_resp = _verify(client, token_dict, "/path/B", "read")
        assert verify_resp.status_code == 200

        data = verify_resp.get_json()
        assert data["valid"] is False

    def test_verify_wrong_operation(self, client):
        """A token for 'read' should not verify for 'write'."""
        auth_resp = _authorize(
            client, operation="read", session_id="session-op-test"
        )
        token_dict = auth_resp.get_json()["token"]

        verify_resp = _verify(client, token_dict, "/data/test.txt", "write")
        assert verify_resp.status_code == 200

        data = verify_resp.get_json()
        assert data["valid"] is False

    def test_verify_missing_token_field_returns_400(self, client):
        """POST /verify without the token field should return 400."""
        resp = client.post(
            "/verify",
            json={"resource": "/data/test.txt", "operation": "read"},
        )
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["valid"] is False
        assert "Missing token field" in data["message"]

    def test_verify_missing_resource_or_operation_returns_400(self, client):
        """POST /verify without resource or operation should return 400."""
        auth_resp = _authorize(client, session_id="session-missing-fields")
        token_dict = auth_resp.get_json()["token"]

        resp = client.post("/verify", json={"token": token_dict})
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["valid"] is False
        assert "Missing resource or operation" in data["message"]


# ===================================================================
# 4. Audit Endpoints
# ===================================================================

class TestAuditEndpoints:
    """Tests for POST /audit, GET /audit/query, and GET /audit/stats."""

    def _post_audit(self, client, operation="read", resource="/data/test.txt",
                    session_id="session-audit-001", decision="allowed"):
        """Helper to post a valid audit log entry."""
        return client.post(
            "/audit",
            json={
                "operation": operation,
                "resource": resource,
                "session_id": session_id,
                "user_prompt": "Test audit prompt",
                "decision": decision,
                "reason": "Operation permitted",
                "risk_level": "low",
            },
        )

    def test_audit_log_returns_201(self, client):
        """POST /audit with valid data returns 201 with the log entry."""
        resp = self._post_audit(client)
        assert resp.status_code == 201

        data = resp.get_json()
        assert data["success"] is True
        assert data["log_entry"]["operation"] == "read"
        assert data["log_entry"]["resource"] == "/data/test.txt"
        assert data["log_entry"]["decision"] == "allowed"

    def test_audit_query_returns_logs(self, client):
        """GET /audit/query returns previously logged audit entries."""
        # Log an entry first.
        self._post_audit(client, session_id="session-query-test")

        resp = client.get("/audit/query")
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True
        assert data["total"] >= 1
        assert isinstance(data["logs"], list)
        assert len(data["logs"]) >= 1

    def test_audit_query_filters_by_session(self, client):
        """GET /audit/query?session_id=X returns only entries for that session."""
        self._post_audit(client, session_id="session-filter-A")
        self._post_audit(client, session_id="session-filter-B")

        resp = client.get("/audit/query?session_id=session-filter-A")
        assert resp.status_code == 200

        data = resp.get_json()
        for entry in data["logs"]:
            assert entry["session_id"] == "session-filter-A"

    def test_audit_stats_returns_statistics(self, client):
        """GET /audit/stats returns aggregate statistics."""
        self._post_audit(client, operation="read")
        self._post_audit(client, operation="write", decision="denied")

        resp = client.get("/audit/stats")
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True
        stats = data["stats"]
        assert stats["total_operations"] >= 2
        assert "read" in stats["operations_by_type"]
        assert "write" in stats["operations_by_type"]

    def test_audit_missing_fields_returns_400(self, client):
        """POST /audit with missing required fields returns 400."""
        resp = client.post("/audit", json={"operation": "read"})
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["success"] is False
        assert "Missing required fields" in data["error"]


# ===================================================================
# 5. Authorization Management
# ===================================================================

class TestAuthorizationManagement:
    """Tests for GET /authorizations/list and POST /authorizations/clear."""

    def test_list_authorizations_returns_list(self, client):
        """GET /authorizations/list returns all stored authorizations."""
        # Create two authorizations.
        _authorize(client, session_id="session-list-001")
        _authorize(client, session_id="session-list-002")

        resp = client.get("/authorizations/list")
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True
        assert data["total"] >= 2
        assert isinstance(data["authorizations"], list)

    def test_list_authorizations_filter_by_session(self, client):
        """GET /authorizations/list?session_id=X filters results."""
        _authorize(client, session_id="session-list-A")
        _authorize(client, session_id="session-list-B")

        resp = client.get("/authorizations/list?session_id=session-list-A")
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["total"] >= 1
        for auth in data["authorizations"]:
            assert auth["session_id"] == "session-list-A"

    def test_clear_all_authorizations(self, client):
        """POST /authorizations/clear with no session_id clears everything."""
        _authorize(client, session_id="session-clear-001")
        _authorize(client, session_id="session-clear-002")

        resp = client.post("/authorizations/clear", json={})
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True

        # Verify the list is now empty.
        list_resp = client.get("/authorizations/list")
        list_data = list_resp.get_json()
        assert list_data["total"] == 0

    def test_clear_authorizations_by_session(self, client):
        """POST /authorizations/clear with a session_id only clears that session."""
        _authorize(client, session_id="session-clear-target")
        _authorize(client, session_id="session-clear-keep")

        resp = client.post(
            "/authorizations/clear",
            json={"session_id": "session-clear-target"},
        )
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True

        # The targeted session should be gone, the other should remain.
        list_resp = client.get("/authorizations/list")
        list_data = list_resp.get_json()
        remaining_sessions = [
            a["session_id"] for a in list_data["authorizations"]
        ]
        assert "session-clear-target" not in remaining_sessions
        assert "session-clear-keep" in remaining_sessions


# ===================================================================
# 6. Agent Message Logging
# ===================================================================

class TestAgentMessage:
    """Tests for POST /agent/message."""

    def test_agent_message_returns_200(self, client):
        """POST /agent/message with valid messages returns success."""
        resp = client.post(
            "/agent/message",
            json={
                "messages": [
                    {"role": "user", "content": "Read the config file"},
                    {"role": "assistant", "content": "I will read /etc/config for you."},
                ],
                "session_id": "session-agent-001",
            },
        )
        assert resp.status_code == 200

        data = resp.get_json()
        assert data["success"] is True
        assert "Logged 2 messages" in data["message"]

    def test_agent_message_missing_messages_returns_400(self, client):
        """POST /agent/message without the messages field returns 400."""
        resp = client.post(
            "/agent/message",
            json={"session_id": "session-agent-002"},
        )
        assert resp.status_code == 400

        data = resp.get_json()
        assert data["success"] is False
        assert "Missing messages field" in data["error"]

    def test_agent_message_logs_to_audit(self, client):
        """Agent messages should be recorded as audit log entries."""
        client.post(
            "/agent/message",
            json={
                "messages": [
                    {"role": "user", "content": "Delete the temp files"},
                ],
                "session_id": "session-agent-audit",
            },
        )

        # Check the audit query for the logged message.
        resp = client.get(
            "/audit/query?session_id=session-agent-audit"
        )
        data = resp.get_json()
        assert data["total"] >= 1


# ===================================================================
# 7. Full Lifecycle Tests
# ===================================================================

class TestFullLifecycle:
    """End-to-end tests combining authorize, verify, and audit."""

    def test_authorize_verify_lifecycle(self, client):
        """Authorize a read operation, verify it, and confirm audit trail."""
        # Step 1: Authorize.
        auth_resp = _authorize(
            client,
            resource="/home/user/document.txt",
            operation="read",
            session_id="session-lifecycle-001",
        )
        assert auth_resp.status_code == 201
        token_dict = auth_resp.get_json()["token"]

        # Step 2: Verify with matching parameters.
        verify_resp = _verify(
            client, token_dict, "/home/user/document.txt", "read"
        )
        assert verify_resp.status_code == 200
        assert verify_resp.get_json()["valid"] is True

        # Step 3: Verify with wrong operation.
        bad_op_resp = _verify(
            client, token_dict, "/home/user/document.txt", "write"
        )
        assert bad_op_resp.get_json()["valid"] is False

        # Step 4: Verify with wrong resource.
        bad_res_resp = _verify(
            client, token_dict, "/home/user/other.txt", "read"
        )
        assert bad_res_resp.get_json()["valid"] is False

    def test_authorize_verify_audit_trail(self, client):
        """After authorizing and verifying, audit logs should capture the
        operations when explicitly logged."""
        # Authorize.
        auth_resp = _authorize(
            client,
            resource="/project/src/main.py",
            operation="write",
            session_id="session-trail-001",
        )
        assert auth_resp.status_code == 201

        # Log an audit event for the write operation.
        audit_resp = client.post(
            "/audit",
            json={
                "operation": "write",
                "resource": "/project/src/main.py",
                "session_id": "session-trail-001",
                "user_prompt": "Edit main.py",
                "decision": "allowed",
                "reason": "Valid token",
                "risk_level": "medium",
            },
        )
        assert audit_resp.status_code == 201

        # Verify the audit query returns the entry.
        query_resp = client.get(
            "/audit/query?session_id=session-trail-001&operation=write"
        )
        data = query_resp.get_json()
        assert data["total"] >= 1
        assert data["logs"][0]["operation"] == "write"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
