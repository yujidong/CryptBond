"""Run both the original and extended evidence gates."""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main() -> None:
    subprocess.check_call([sys.executable, str(ROOT / "eval" / "verify_evidence.py")], cwd=ROOT)
    subprocess.check_call([
        sys.executable, str(ROOT / "eval" / "verify_extended_evidence.py"),
        "--require-complete",
    ], cwd=ROOT)


if __name__ == "__main__":
    main()
