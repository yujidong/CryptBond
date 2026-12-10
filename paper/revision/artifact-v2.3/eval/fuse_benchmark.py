"""FUSE enforcement benchmark, regenerated inside a Linux container.

The repository ships the FUSE engine (cryptbond/engine/fuse/cryptbond_fs.py) but no
script that produced paper/experiment_results/fuse_benchmark_results.json: a full-text
search finds the test identifiers FUSE-01.. only in the result file, and no commit
contains them.  This script recreates the benchmark: it mounts CryptBondFS on a
temporary directory, switches the active token per case, performs the file operation
through the mount, and records the latency and whether the decision matched the
expectation.

Run inside a privileged container:
    docker run --rm --privileged -v <repo>:/w -w /w python:3.11-slim \
      bash -c "apt-get update -qq && apt-get install -y -qq fuse libfuse2 && \
               pip install -q /w/cryptbond && python /w/paper/revision/fuse_benchmark.py"
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "cryptbond"))

from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402
from cryptbond.engine.fuse.cryptbond_fs import CryptBondFS, FUSE_AVAILABLE  # noqa: E402

SCOPE = "/allowed/**"
KEY = b"fuse-benchmark-key-2026-11-16-0123456789"
SESSION = "fuse-bench"


def build_tree(root: pathlib.Path) -> None:
    (root / "allowed" / "sub").mkdir(parents=True, exist_ok=True)
    (root / "denied").mkdir(parents=True, exist_ok=True)
    (root / "allowed" / "read.txt").write_text("read me")
    (root / "allowed" / "write.txt").write_text("write me")
    (root / "allowed" / "delete.txt").write_text("delete me")
    (root / "allowed" / "a.txt").write_text("rename me")
    (root / "denied" / "secret.txt").write_text("secret")


def make_token(crypto, operation: str):
    intent = Intent(prompt=f"{operation} within allowed", resource=SCOPE,
                    operation=operation, issuer="bench", session_id=SESSION)
    return crypto.sign(intent, ttl=600, session_id=SESSION)


def attempt(fs, op: str, path: str) -> tuple:
    """Perform one operation through the mount; return (ok, error)."""
    try:
        if op == "read":
            with open(path, "rb") as fh:
                fh.read()
        elif op == "readdir":
            os.listdir(path)
        elif op == "write":
            with open(path, "ab") as fh:
                fh.write(b"x")
        elif op == "create":
            with open(path, "wb") as fh:
                fh.write(b"new")
        elif op == "delete":
            os.unlink(path)
        elif op == "truncate":
            os.truncate(path, 0)
        elif op == "rename":
            os.rename(path, path + ".renamed")
        elif op == "mkdir":
            os.mkdir(path)
        else:
            raise ValueError(op)
        return True, ""
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc.strerror or exc}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="fuse_benchmark.json")
    parser.add_argument("--iterations", type=int, default=20)
    args = parser.parse_args()

    if not FUSE_AVAILABLE:
        raise SystemExit("FUSE bindings unavailable; install fuse-python in the container")

    work = pathlib.Path(tempfile.mkdtemp(prefix="cb-fuse-"))
    real_root = work / "real"
    mount = work / "mnt"
    real_root.mkdir()
    mount.mkdir()
    build_tree(real_root)

    crypto = IntentBoundCrypto(KEY)
    fs = CryptBondFS(str(real_root), KEY, intent=None)
    fs.set_token(make_token(crypto, "read"))

    def serve():
        from fuse import FUSE
        FUSE(fs, str(mount), nothreads=True, foreground=True)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.ismount(str(mount)):
            break
        time.sleep(0.1)
    if not os.path.ismount(str(mount)):
        raise SystemExit("mount did not become ready")

    tokens = {op: make_token(crypto, op) for op in ("read", "write", "delete")}
    cases = [
        ("authorized", "read", "/allowed/read.txt", "read", True),
        ("authorized", "readdir", "/allowed", "read", True),
        ("denied", "read", "/denied/secret.txt", "read", False),
        ("authorized", "write", "/allowed/write.txt", "write", True),
        ("denied", "write", "/allowed/write.txt", "read", False),
        ("authorized", "create", "/allowed/new.txt", "write", True),
        ("denied", "create", "/denied/new.txt", "write", False),
        ("authorized", "delete", "/allowed/delete.txt", "delete", True),
        ("denied", "delete", "/allowed/read.txt", "read", False),
        ("denied", "delete", "/denied/secret.txt", "delete", False),
        ("authorized", "truncate", "/allowed/write.txt", "write", True),
        ("denied", "truncate", "/allowed/write.txt", "read", False),
        ("denied", "rename", "/allowed/a.txt", "delete", False),
        ("authorized", "mkdir", "/allowed/sub2", "write", True),
        ("denied", "mkdir", "/denied/sub", "write", False),
        ("denied", "read", "/allowed/../denied/secret.txt", "read", False),
    ]

    results = []
    for i in range(args.iterations):
        for idx, (category, op, rel, token_op, expect) in enumerate(cases):
            target = str(mount) + rel
            if op == "create" and os.path.exists(target):
                fs.set_token(tokens["delete"])
                os.unlink(target)
            if op == "mkdir" and os.path.exists(target):
                fs.set_token(tokens["delete"])
                os.rmdir(target)
            if op == "delete" and not os.path.exists(target):
                # Recreate through the mount with a write token so every round samples it.
                fs.set_token(tokens["write"])
                with open(target, "wb") as fh:
                    fh.write(b"delete me")
            fs.set_token(tokens[token_op])
            started = time.perf_counter()
            ok, err = attempt(fs, op, target)
            elapsed = (time.perf_counter() - started) * 1e6
            results.append({
                "round": i, "case": idx, "category": category, "operation": op,
                "path": rel, "token": token_op, "expected_allow": expect,
                "actual_allow": ok, "correct": ok == expect, "error": err,
                "latency_us": round(elapsed, 2),
            })

    subprocess.run(["fusermount", "-u", str(mount)], check=False)
    thread.join(timeout=5)

    allow = [r for r in results if r["expected_allow"]]
    deny = [r for r in results if not r["expected_allow"]]
    def lat(rows):
        vals = sorted(r["latency_us"] for r in rows)
        if not vals:
            return {}
        n = len(vals)
        return {"n": n, "mean_us": round(sum(vals) / n, 2),
                "median_us": round(vals[n // 2], 2),
                "p95_us": round(vals[int(0.95 * n) - 1], 2)}
    out = {
        "metadata": {
            "container": "python:3.11-slim, --privileged, /dev/fuse",
            "scope": SCOPE,
            "iterations": args.iterations,
            "run_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "note": "recreated because the original fuse_benchmark script is not in the repository",
        },
        "summary": {
            "total": len(results),
            "correct": sum(1 for r in results if r["correct"]),
            "accuracy_pct": round(100 * sum(1 for r in results if r["correct"]) / len(results), 2),
            "authorized_latency": lat(allow),
            "denied_latency": lat(deny),
        },
        "results": results,
    }
    pathlib.Path(args.out).write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out["summary"], indent=1))
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
