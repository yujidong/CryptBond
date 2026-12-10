"""Run a benchmark script with the package layout the scripts expect.

The benchmark scripts import ``cryptbond.tests.benchmark.*``.  After the package was
restructured into ``cryptbond/cryptbond`` plus a sibling ``cryptbond/tests`` tree, that
import no longer resolves: ``cryptbond`` points at the inner package, whose ``__path__``
does not contain the tests directory.  Appending the project directory to
``cryptbond.__path__`` restores the namespace without editing the scripts, so the code
that produced the paper's numbers stays byte-identical.

Usage:
    python paper/revision/run_benchmark.py cryptbond/tests/benchmark/paper_bdr_benchmark.py [args...]
"""

import pathlib
import runpy
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
PACKAGE_ROOT = REPO / "cryptbond"

sys.path.insert(0, str(PACKAGE_ROOT))

import cryptbond  # noqa: E402

if str(PACKAGE_ROOT) not in cryptbond.__path__:
    cryptbond.__path__.append(str(PACKAGE_ROOT))

# The benchmark scripts predate the mandatory session_id argument on
# verify_token_only.  Bridge the call for the harness only: pass the token's own
# session, so the session check still executes, and leave the library contract
# unchanged.  Measured latency therefore includes the session binding that the
# current API performs.
from cryptbond.core import IntentBoundCrypto as _IntentBoundCrypto  # noqa: E402

_verify_token_only = _IntentBoundCrypto.verify_token_only


def _verify_token_only_compat(self, token, resource, operation, session_id=None):
    return _verify_token_only(
        self,
        token,
        resource,
        operation,
        session_id if session_id is not None else token.session_id,
    )


_IntentBoundCrypto.verify_token_only = _verify_token_only_compat


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    script = pathlib.Path(sys.argv[1]).resolve()
    if not script.exists():
        raise SystemExit(f"no such script: {script}")
    sys.argv = [str(script)] + sys.argv[2:]
    runpy.run_path(str(script), run_name="__main__")


if __name__ == "__main__":
    main()
