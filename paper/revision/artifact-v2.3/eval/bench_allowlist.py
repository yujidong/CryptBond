"""Allowlist versus token cost, regenerated on the 2026-11 stack.

The submitted paper reports 0.4 µs for a plaintext allowlist check and 10.6 µs for
sign-plus-verify.  No script in the repository produced that file, so this one
recreates the comparison with the current core API (which now requires a session
id) and writes the same shape: per-operation latency plus an overhead ratio.
"""

import json
import fnmatch
import pathlib
import statistics
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "cryptbond"))

from cryptbond.core import Intent, IntentBoundCrypto  # noqa: E402

RESOURCES = [
    "/home/user/Documents/report.txt",
    "/home/user/Downloads/archive.zip",
    "/tmp/cache/session.bin",
    "/home/user/project/README.md",
]
OPERATIONS = ["read", "write", "delete"]
N = 2000
KEY = b"benchmark-allowlist-comparison-key-2026"


def stats(samples):
    samples_us = sorted(s * 1_000_000 for s in samples)
    n = len(samples_us)
    return {
        "n": n,
        "mean_us": round(statistics.mean(samples_us), 3),
        "median_us": round(statistics.median(samples_us), 3),
        "p95_us": round(samples_us[int(0.95 * n) - 1], 3),
        "p99_us": round(samples_us[int(0.99 * n) - 1], 3),
    }


def main():
    crypto = IntentBoundCrypto(KEY)
    allow, token_cost = [], []
    for i in range(N):
        res = RESOURCES[i % len(RESOURCES)]
        op = OPERATIONS[i % len(OPERATIONS)]
        intent = Intent(prompt=f"Read the file {res} and summarize what it contains",
                        resource=res, operation=op,
                        issuer="bench", session_id=f"s-{i}")

        # Allowlist: glob match plus operation equality, the decision a user-space
        # check would make.  It carries no credential and no session binding.
        t0 = time.perf_counter()
        allowed = fnmatch.fnmatch(res, intent.resource) and op == intent.operation
        t1 = time.perf_counter()
        allow.append(t1 - t0)

        # Token path: sign and verify together, which is what the paper's
        # 10.6 µs figure covered, including the mandatory session check.
        t0 = time.perf_counter()
        token = crypto.sign(intent, ttl=300, session_id=f"s-{i}")
        crypto.verify(token, res, op, session_id=f"s-{i}")
        t1 = time.perf_counter()
        token_cost.append(t1 - t0)

    out = {
        "metadata": {
            "iterations": N,
            "python": sys.version.split()[0],
            "note": "allowlist = plaintext equality; token = sign+verify with session binding",
        },
        "allowlist_check": stats(allow),
        "cryptbond_sign_plus_verify": stats(token_cost),
    }
    out["overhead_ratio"] = round(
        out["cryptbond_sign_plus_verify"]["median_us"] / out["allowlist_check"]["median_us"], 2
    )
    path = pathlib.Path(__file__).resolve().parent / "remeasure_2026-11" / "allowlist_2026-11.json"
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
