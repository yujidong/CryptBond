"""Production mode requires an administrator-defined scope ceiling."""

import pytest

from cryptbond.core import ConfigurationError, IntentBoundCrypto, Intent
from cryptbond.daemon.server import CryptBondDaemon, load_ceiling_policy
from cryptbond.integrations.openclaw.guard import OpenClawGuard

KEY = b"r" * 32


def test_production_refuses_to_sign_without_ceiling():
    crypto = IntentBoundCrypto(KEY, require_ceiling=True)
    intent = Intent("update", "/tmp/a", "write", session_id="prod")
    with pytest.raises(ConfigurationError, match="requires an organizational ceiling"):
        crypto.sign(intent, session_id="prod")


def test_production_signs_inside_configured_ceiling():
    crypto = IntentBoundCrypto(KEY, require_ceiling=True)
    crypto.set_ceiling([("/srv/app/**", "write")])
    intent = Intent("update", "/srv/app/a", "write", session_id="prod")
    token = crypto.sign(intent, session_id="prod")
    assert crypto.verify(token, "/srv/app/a", "write", session_id="prod")[0]


def test_production_cannot_clear_ceiling():
    crypto = IntentBoundCrypto(KEY, require_ceiling=True)
    with pytest.raises(ConfigurationError):
        crypto.clear_ceiling()
    with pytest.raises(ConfigurationError):
        crypto.set_ceiling(None)


def test_daemon_propagates_production_requirement():
    daemon = CryptBondDaemon(KEY, require_ceiling=True)
    intent = Intent("read", "/tmp/a", "read", session_id="prod")
    with pytest.raises(ConfigurationError):
        daemon.crypto.sign(intent, session_id="prod")


def test_guard_exposes_production_requirement(tmp_path):
    guard = OpenClawGuard(str(tmp_path), master_key=KEY, require_ceiling=True)
    with pytest.raises(ConfigurationError):
        guard.protect_proposal("update", "/tmp/a", "write", confirm=lambda candidate: True)


def test_policy_file_is_validated(tmp_path):
    import json
    path = tmp_path / "ceiling.json"
    path.write_text(json.dumps([{"resource": "/srv/**", "operation": "write"}]), encoding="utf-8")
    assert load_ceiling_policy(str(path)) == [("/srv/**", "write")]
    path.write_text(json.dumps([{"resource": "/srv/**"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="nonempty"):
        load_ceiling_policy(str(path))
