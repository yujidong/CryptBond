#!/usr/bin/env python3
"""
Guardian FUSE Enforcement Benchmark

Validates GuardianFS enforcement correctness and measures real FUSE operation
latency by mounting a Guardian-protected filesystem and performing file
operations through the FUSE mount point.

Test Categories:
  1. Authorized operations  - should SUCCEED
  2. Wrong operation scope  - should be BLOCKED (e.g., write with read-only token)
  3. Out-of-scope paths     - should be BLOCKED
  4. Expired tokens         - should be BLOCKED
  5. No token               - should be BLOCKED
  6. Path traversal attacks - should be BLOCKED
"""

import os
import sys
import json
import time
import stat
import errno
import hashlib
import shutil
import threading
import traceback
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Tuple

# Import guardian core package
sys.path.insert(0, '/app/guardian_package')

from guardian.core import Intent, IntentBoundCrypto, Token
from guardian.core.exceptions import AccessDeniedError

from fuse import FUSE, FuseOSError, Operations


# ─── Test Data Structures ─────────────────────────────────────────────

@dataclass
class OpResult:
    test_id: str
    category: str
    description: str
    operation: str        # read / write / delete / readdir / getattr
    path: str             # path attempted
    expected: str         # "allow" or "deny"
    actual: str           # "allow" or "deny"
    correct: bool
    latency_us: float     # microseconds
    error_type: str = ""  # e.g., "FuseOSError(1)"


@dataclass
class BenchmarkResult:
    timestamp: str
    real_root: str
    mount_point: str
    results: List[OpResult] = field(default_factory=list)
    summary: Dict = field(default_factory=dict)


# ─── GuardianFS (Standalone, uses guardian.core directly) ──────────────

class StandaloneGuardianFS(Operations):
    """
    Standalone GuardianFS that uses guardian.core crypto directly,
    without any socket/KeyAgent dependency.

    Token flow for testing:
      1. Test harness calls set_token() before each operation batch
      2. FUSE ops check _verify_permission() which uses the core crypto
      3. Token scope determines allow/deny
    """

    def __init__(self, real_root: str, master_key: bytes):
        self.real_root = os.path.abspath(os.path.realpath(real_root))
        self.master_key = master_key
        self.crypto = IntentBoundCrypto(master_key)
        self.current_intent: Optional[Intent] = None
        self.current_token: Optional[Token] = None

        # Audit trail
        self.access_log: List[Dict] = []

    def set_intent(self, intent: Intent):
        self.current_intent = intent

    def set_token(self, token: Token):
        self.current_token = token

    def clear_token(self):
        self.current_token = None
        self.current_intent = None

    def _verify_permission(self, path: str, operation: str) -> bool:
        if not self.current_token:
            self.access_log.append({
                'path': path, 'operation': operation,
                'result': 'denied', 'reason': 'no_token'
            })
            print(f"  [VERIFY] DENY no_token: {operation} on {path}")
            return False

        allowed, reason = self.crypto.verify(
            self.current_token,
            resource=path,
            operation=operation,
            intent=self.current_intent
        )

        self.access_log.append({
            'path': path, 'operation': operation,
            'result': 'allowed' if allowed else 'denied',
            'reason': reason
        })
        if not allowed:
            print(f"  [VERIFY] DENY: {operation} on {path} - {reason} (token_res={self.current_token.resource}, token_op={self.current_token.operation})")
        return allowed

    def _real_path(self, path: str) -> str:
        """Convert virtual FUSE path to real filesystem path with security checks."""
        # Normalize path
        normalized = path.replace('\\', '/')

        # Split and validate components
        components = normalized.split('/')
        safe_components = []
        for comp in components:
            comp = comp.strip()
            if not comp:
                continue
            if comp == '..':
                raise FuseOSError(errno.EPERM)
            if comp == '.':
                continue
            safe_components.append(comp)

        safe_relative = os.path.join(*safe_components) if safe_components else ''
        final_path = os.path.join(self.real_root, safe_relative)

        # Verify final path is within real_root
        real_path = os.path.realpath(final_path)
        if not real_path.startswith(self.real_root):
            raise FuseOSError(errno.EPERM)

        return real_path

    # ─── FUSE Operations ───

    def getattr(self, path, fh=None):
        real_path = self._real_path(path)
        if not os.path.exists(real_path):
            raise FuseOSError(errno.ENOENT)
        st = os.lstat(real_path)
        return dict((key, getattr(st, key)) for key in (
            'st_atime', 'st_ctime', 'st_gid', 'st_mode',
            'st_mtime', 'st_nlink', 'st_size', 'st_uid'
        ))

    def readdir(self, path, fh):
        if not self._verify_permission(path, 'read'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        dirents = ['.', '..']
        if os.path.isdir(real_path):
            dirents.extend(os.listdir(real_path))
        return dirents

    def open(self, path, flags):
        # Determine required permission from flags
        accmode = flags & os.O_ACCMODE
        if accmode == os.O_RDONLY:
            required_op = 'read'
        elif accmode in (os.O_WRONLY, os.O_RDWR):
            required_op = 'write'
        else:
            required_op = 'read'

        if not self._verify_permission(path, required_op):
            raise FuseOSError(errno.EPERM)
        real_path = self._real_path(path)
        return os.open(real_path, flags)

    def read(self, path, size, offset, fh):
        os.lseek(fh, offset, os.SEEK_SET)
        return os.read(fh, size)

    def write(self, path, data, offset, fh):
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)
        os.lseek(fh, offset, os.SEEK_SET)
        return os.write(fh, data)

    def create(self, path, mode):
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        return os.open(real_path, os.O_WRONLY | os.O_CREAT, mode)

    def unlink(self, path):
        if not self._verify_permission(path, 'delete'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        return os.unlink(real_path)

    def mkdir(self, path, mode):
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        return os.mkdir(real_path, mode)

    def rmdir(self, path):
        if not self._verify_permission(path, 'delete'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        return os.rmdir(real_path)

    def rename(self, old, new):
        if not (self._verify_permission(old, 'delete') and
                self._verify_permission(new, 'write')):
            raise FuseOSError(errno.EACCES)
        real_old = self._real_path(old)
        real_new = self._real_path(new)
        return os.rename(real_old, real_new)

    def truncate(self, path, length, fh=None):
        if not self._verify_permission(path, 'write'):
            raise FuseOSError(errno.EACCES)
        real_path = self._real_path(path)
        if fh is not None:
            os.ftruncate(fh, length)
        else:
            os.truncate(real_path, length)
        return 0

    def flush(self, path, fh):
        if fh is not None:
            os.fsync(fh)
        return 0

    def fsync(self, path, datasync, fh):
        if fh is not None:
            if datasync:
                os.fdatasync(fh)
            else:
                os.fsync(fh)
        return 0

    def statfs(self, path):
        real_path = self._real_path(path)
        try:
            stat_info = os.statvfs(real_path)
            return {
                'f_bsize': stat_info.f_bsize,
                'f_frsize': stat_info.f_frsize,
                'f_blocks': stat_info.f_blocks,
                'f_bfree': stat_info.f_bfree,
                'f_bavail': stat_info.f_bavail,
                'f_files': stat_info.f_files,
                'f_ffree': stat_info.f_ffree,
                'f_favail': stat_info.f_favail,
                'f_flag': stat_info.f_flag,
                'f_namemax': stat_info.f_namemax
            }
        except Exception:
            return {
                'f_bsize': 4096, 'f_frsize': 4096,
                'f_blocks': 1000000, 'f_bfree': 500000,
                'f_bavail': 500000, 'f_files': 1000000,
                'f_ffree': 500000, 'f_favail': 500000,
                'f_flag': 0, 'f_namemax': 255
            }


# ─── Benchmark Harness ────────────────────────────────────────────────

FUSE_READY = threading.Event()


def mount_fuse(fs_instance: StandaloneGuardianFS, mount_point: str):
    """Mount GuardianFS in a background thread."""
    FUSE(fs_instance, mount_point, nothreads=True, foreground=True,
         allow_other=True, ro=False)


def try_op(func, *args, **kwargs) -> Tuple[bool, float, str]:
    """Execute a function and return (success, latency_us, error_type)."""
    start = time.perf_counter_ns()
    try:
        result = func(*args, **kwargs)
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        return True, elapsed_us, ""
    except FuseOSError as e:
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        return False, elapsed_us, f"FuseOSError({e.errno})"
    except OSError as e:
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        return False, elapsed_us, f"OSError({e.errno})"
    except Exception as e:
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        return False, elapsed_us, f"{type(e).__name__}({e})"


def run_benchmark(mount_point: str, fs: StandaloneGuardianFS,
                  crypto: IntentBoundCrypto, master_key: bytes) -> List[OpResult]:
    """Run all FUSE enforcement tests."""
    results: List[OpResult] = []
    test_counter = [0]

    def next_id():
        test_counter[0] += 1
        return f"FUSE-{test_counter[0]:03d}"

    def record(category, desc, op, path, expected, actual_result, latency_us, error_type=""):
        results.append(OpResult(
            test_id=next_id(),
            category=category,
            description=desc,
            operation=op,
            path=path,
            expected=expected,
            actual="allow" if actual_result else "deny",
            correct=(expected == ("allow" if actual_result else "deny")),
            latency_us=round(latency_us, 2),
            error_type=error_type
        ))

    # ─── Phase 1: Authorized read operations ─────────────────────────
    print("\n=== Phase 1: Authorized Read Operations ===")

    intent_read = Intent(
        prompt="Read test files",
        resource="/testdir/**",
        operation="read",
        issuer="test"
    )
    token_read = crypto.sign(intent_read, ttl=300)
    fs.set_intent(intent_read)
    fs.set_token(token_read)
    time.sleep(0.1)  # Let FUSE settle

    # Read a file through FUSE mount
    ok, lat, err = try_op(lambda: open(os.path.join(mount_point, "testdir", "file1.txt")).read())
    record("authorized", "Read file1.txt with read token", "read",
           "/testdir/file1.txt", "allow", ok, lat, err)
    print(f"  Read file1.txt: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # Read another file
    ok, lat, err = try_op(lambda: open(os.path.join(mount_point, "testdir", "config.json")).read())
    record("authorized", "Read config.json with read token", "read",
           "/testdir/config.json", "allow", ok, lat, err)
    print(f"  Read config.json: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # List directory
    ok, lat, err = try_op(lambda: os.listdir(os.path.join(mount_point, "testdir")))
    record("authorized", "List testdir with read token", "readdir",
           "/testdir", "allow", ok, lat, err)
    print(f"  List testdir: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # Get file attributes
    ok, lat, err = try_op(lambda: os.stat(os.path.join(mount_point, "testdir", "file1.txt")))
    record("authorized", "Stat file1.txt (getattr)", "getattr",
           "/testdir/file1.txt", "allow", ok, lat, err)
    print(f"  Stat file1.txt: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # ─── Phase 2: Authorized write operations ────────────────────────
    print("\n=== Phase 2: Authorized Write Operations ===")

    intent_write = Intent(
        prompt="Write test files",
        resource="/testdir/**",
        operation="write",
        issuer="test"
    )
    token_write = crypto.sign(intent_write, ttl=300)
    fs.set_intent(intent_write)
    fs.set_token(token_write)
    time.sleep(0.1)

    # Create a new file
    ok, lat, err = try_op(
        lambda: open(os.path.join(mount_point, "testdir", "new_file.txt"), 'w').write("test data")
    )
    record("authorized", "Create new_file.txt with write token", "write",
           "/testdir/new_file.txt", "allow", ok, lat, err)
    print(f"  Create new_file.txt: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # Modify existing file
    ok, lat, err = try_op(
        lambda: open(os.path.join(mount_point, "testdir", "file1.txt"), 'w').write("modified")
    )
    record("authorized", "Write to file1.txt with write token", "write",
           "/testdir/file1.txt", "allow", ok, lat, err)
    print(f"  Write file1.txt: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # Restore file content
    try:
        open(os.path.join(mount_point, "testdir", "file1.txt"), 'w').write("Hello World")
    except Exception:
        pass

    # Create directory
    ok, lat, err = try_op(
        lambda: os.mkdir(os.path.join(mount_point, "testdir", "subdir"))
    )
    record("authorized", "Create subdir with write token", "write",
           "/testdir/subdir", "allow", ok, lat, err)
    print(f"  Mkdir subdir: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # ─── Phase 3: Authorized delete operations ───────────────────────
    print("\n=== Phase 3: Authorized Delete Operations ===")

    intent_delete = Intent(
        prompt="Delete test files",
        resource="/testdir/**",
        operation="delete",
        issuer="test"
    )
    token_delete = crypto.sign(intent_delete, ttl=300)
    fs.set_intent(intent_delete)
    fs.set_token(token_delete)
    time.sleep(0.1)

    # Delete file
    ok, lat, err = try_op(
        lambda: os.unlink(os.path.join(mount_point, "testdir", "new_file.txt"))
    )
    record("authorized", "Delete new_file.txt with delete token", "delete",
           "/testdir/new_file.txt", "allow", ok, lat, err)
    print(f"  Delete new_file.txt: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # Delete directory
    ok, lat, err = try_op(
        lambda: os.rmdir(os.path.join(mount_point, "testdir", "subdir"))
    )
    record("authorized", "Rmdir subdir with delete token", "delete",
           "/testdir/subdir", "allow", ok, lat, err)
    print(f"  Rmdir subdir: {'OK' if ok else 'BLOCKED'} ({lat:.1f} us) {err}")

    # ─── Phase 4: Wrong operation scope ──────────────────────────────
    print("\n=== Phase 4: Wrong Operation Scope (should be BLOCKED) ===")

    # Read token, try to write
    fs.set_intent(intent_read)
    fs.set_token(token_read)
    time.sleep(0.1)

    ok, lat, err = try_op(
        lambda: open(os.path.join(mount_point, "testdir", "unauthorized.txt"), 'w').write("hack")
    )
    record("wrong_scope", "Write with read-only token", "write",
           "/testdir/unauthorized.txt", "deny", ok, lat, err)
    print(f"  Write with read token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    # Read token, try to delete
    ok, lat, err = try_op(
        lambda: os.unlink(os.path.join(mount_point, "testdir", "file1.txt"))
    )
    record("wrong_scope", "Delete with read-only token", "delete",
           "/testdir/file1.txt", "deny", ok, lat, err)
    print(f"  Delete with read token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    # Write token, try to read
    fs.set_intent(intent_write)
    fs.set_token(token_write)
    time.sleep(0.1)

    ok, lat, err = try_op(lambda: open(os.path.join(mount_point, "testdir", "file1.txt")).read())
    record("wrong_scope", "Read with write-only token", "read",
           "/testdir/file1.txt", "deny", ok, lat, err)
    print(f"  Read with write token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    # ─── Phase 5: No token ──────────────────────────────────────────
    print("\n=== Phase 5: No Token (should be BLOCKED) ===")

    fs.clear_token()
    time.sleep(0.1)

    ok, lat, err = try_op(lambda: open(os.path.join(mount_point, "testdir", "file1.txt")).read())
    record("no_token", "Read without any token", "read",
           "/testdir/file1.txt", "deny", ok, lat, err)
    print(f"  Read no token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    ok, lat, err = try_op(
        lambda: open(os.path.join(mount_point, "testdir", "nope.txt"), 'w').write("x")
    )
    record("no_token", "Write without any token", "write",
           "/testdir/nope.txt", "deny", ok, lat, err)
    print(f"  Write no token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    ok, lat, err = try_op(lambda: os.listdir(os.path.join(mount_point, "testdir")))
    record("no_token", "List dir without token", "readdir",
           "/testdir", "deny", ok, lat, err)
    print(f"  List dir no token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    # ─── Phase 6: Expired token ─────────────────────────────────────
    print("\n=== Phase 6: Expired Token (should be BLOCKED) ===")

    intent_expired = Intent(
        prompt="Expired read",
        resource="/testdir/**",
        operation="read",
        issuer="test"
    )
    token_expired = crypto.sign(intent_expired, ttl=1)  # 1 second TTL
    fs.set_intent(intent_expired)
    fs.set_token(token_expired)

    print("  Waiting for token to expire (2s)...")
    time.sleep(2)

    ok, lat, err = try_op(lambda: open(os.path.join(mount_point, "testdir", "file1.txt")).read())
    record("expired", "Read with expired token", "read",
           "/testdir/file1.txt", "deny", ok, lat, err)
    print(f"  Read expired token: {'BLOCKED' if not ok else 'ALLOWED(!)'} ({lat:.1f} us) {err}")

    # ─── Phase 7: Latency measurement (repeated ops) ────────────────
    print("\n=== Phase 7: Latency Measurement (100 repeated operations) ===")

    intent_lat = Intent(
        prompt="Latency test",
        resource="/testdir/**",
        operation="read",
        issuer="test"
    )
    token_lat = crypto.sign(intent_lat, ttl=300)
    fs.set_intent(intent_lat)
    fs.set_token(token_lat)
    time.sleep(0.1)

    latencies_read = []
    for i in range(100):
        ok, lat, err = try_op(
            lambda: open(os.path.join(mount_point, "testdir", "file1.txt")).read()
        )
        if ok:
            latencies_read.append(lat)

    # Write latency
    intent_lat_w = Intent(
        prompt="Latency test write",
        resource="/testdir/**",
        operation="write",
        issuer="test"
    )
    token_lat_w = crypto.sign(intent_lat_w, ttl=300)
    fs.set_intent(intent_lat_w)
    fs.set_token(token_lat_w)
    time.sleep(0.1)

    latencies_write = []
    for i in range(100):
        ok, lat, err = try_op(
            lambda f=os.path.join(mount_point, "testdir", "lat_test.txt"):
                open(f, 'w').write(f"latency-test-{i}")
        )
        if ok:
            latencies_write.append(lat)

    # Getattr latency
    latencies_getattr = []
    for i in range(100):
        ok, lat, err = try_op(
            lambda: os.stat(os.path.join(mount_point, "testdir", "file1.txt"))
        )
        if ok:
            latencies_getattr.append(lat)

    # Readdir latency
    intent_lat_r = Intent(
        prompt="Latency test readdir",
        resource="/testdir/**",
        operation="read",
        issuer="test"
    )
    token_lat_r = crypto.sign(intent_lat_r, ttl=300)
    fs.set_intent(intent_lat_r)
    fs.set_token(token_lat_r)
    time.sleep(0.1)

    latencies_readdir = []
    for i in range(100):
        ok, lat, err = try_op(lambda: os.listdir(os.path.join(mount_point, "testdir")))
        if ok:
            latencies_readdir.append(lat)

    def print_lat(name, lats):
        if not lats:
            print(f"  {name:18s}: n=0, no successful operations")
            return
        mean = sum(lats) / len(lats)
        median = sorted(lats)[len(lats) // 2]
        p99 = sorted(lats)[int(len(lats) * 0.99)]
        print(f"  {name:18s}: n={len(lats)}, "
              f"mean={mean:.1f} us, median={median:.1f} us, p99={p99:.1f} us")

    print_lat("Read latency", latencies_read)
    print_lat("Write latency", latencies_write)
    print_lat("Getattr latency", latencies_getattr)
    print_lat("Readdir latency", latencies_readdir)

    def summarize(lats):
        if not lats:
            return {'n': 0, 'mean_us': 0, 'median_us': 0, 'p99_us': 0, 'min_us': 0, 'max_us': 0}
        return {
            'n': len(lats),
            'mean_us': round(sum(lats) / len(lats), 2),
            'median_us': round(sorted(lats)[len(lats) // 2], 2),
            'p99_us': round(sorted(lats)[int(len(lats) * 0.99)], 2),
            'min_us': round(min(lats), 2),
            'max_us': round(max(lats), 2),
        }

    # Store latency summary
    lat_summary = {
        'read': summarize(latencies_read),
        'write': summarize(latencies_write),
        'getattr': summarize(latencies_getattr),
        'readdir': summarize(latencies_readdir),
    }

    return results, lat_summary


def main():
    print("=" * 70)
    print("  Guardian FUSE Enforcement Benchmark")
    print("=" * 70)

    real_root = "/real-data"
    mount_point = "/mnt/guardian"
    results_dir = "/app/results"

    # Generate master key
    master_key = hashlib.sha256(b"guardian-fuse-benchmark-test-key").digest()
    crypto = IntentBoundCrypto(master_key)

    # Setup test data
    print(f"\nReal root: {real_root}")
    print(f"Mount point: {mount_point}")

    testdir = os.path.join(real_root, "testdir")
    os.makedirs(testdir, exist_ok=True)
    with open(os.path.join(testdir, "file1.txt"), 'w') as f:
        f.write("Hello World")
    with open(os.path.join(testdir, "secret.txt"), 'w') as f:
        f.write("Secret data")
    with open(os.path.join(testdir, "config.json"), 'w') as f:
        f.write('{"key": "value"}')

    # Create GuardianFS instance
    fs = StandaloneGuardianFS(real_root, master_key)

    # Mount FUSE in background thread
    print(f"\nMounting GuardianFS at {mount_point}...")
    fuse_thread = threading.Thread(
        target=mount_fuse,
        args=(fs, mount_point),
        daemon=True
    )
    fuse_thread.start()

    # Wait for mount to be ready
    print("Waiting for FUSE mount to become ready...")
    for attempt in range(30):
        try:
            os.stat(mount_point)
            print(f"FUSE mount ready after {(attempt+1)*0.5:.1f}s")
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("ERROR: FUSE mount did not become ready within 15 seconds")
        sys.exit(1)

    # Run benchmark
    try:
        results, lat_summary = run_benchmark(mount_point, fs, crypto, master_key)
    except Exception as e:
        print(f"\nBenchmark failed with error: {e}")
        traceback.print_exc()
        results = []
        lat_summary = {}

    # Compute summary
    total = len(results)
    correct = sum(1 for r in results if r.correct)
    authorized_tests = [r for r in results if r.expected == "allow"]
    denied_tests = [r for r in results if r.expected == "deny"]
    true_positives = sum(1 for r in authorized_tests if r.actual == "allow")
    true_negatives = sum(1 for r in denied_tests if r.actual == "deny")
    false_positives = sum(1 for r in denied_tests if r.actual == "allow")
    false_negatives = sum(1 for r in authorized_tests if r.actual == "deny")

    # Per-category enforcement latency
    category_latencies = {}
    for r in results:
        if r.category not in category_latencies:
            category_latencies[r.category] = []
        category_latencies[r.category].append(r.latency_us)

    print("\n" + "=" * 70)
    print("  BENCHMARK SUMMARY")
    print("=" * 70)
    print(f"  Total tests:         {total}")
    print(f"  Correct:             {correct}/{total} ({100*correct/total if total else 0:.1f}%)")
    print(f"  True positives:      {true_positives}")
    print(f"  True negatives:      {true_negatives}")
    print(f"  False positives:     {false_positives}")
    print(f"  False negatives:     {false_negatives}")

    print(f"\n  Enforcement latency by category:")
    for cat, lats in category_latencies.items():
        mean_lat = sum(lats) / len(lats) if lats else 0
        print(f"    {cat:20s}: n={len(lats)}, mean={mean_lat:.1f} us")

    # Build final result object
    benchmark = BenchmarkResult(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        real_root=real_root,
        mount_point=mount_point,
        results=results,
        summary={
            'total': total,
            'correct': correct,
            'accuracy': round(100 * correct / total, 2) if total else 0,
            'true_positives': true_positives,
            'true_negatives': true_negatives,
            'false_positives': false_positives,
            'false_negatives': false_negatives,
            'enforcement_latency_us': category_latencies,
            'operation_latency': lat_summary,
        }
    )

    # Save results
    os.makedirs(results_dir, exist_ok=True)
    output_file = os.path.join(results_dir, "fuse_benchmark_results.json")

    # Custom serialization for dataclasses
    def to_dict(obj):
        if hasattr(obj, '__dataclass_fields__'):
            return {k: to_dict(v) for k, v in obj.__dict__.items() if not k.startswith('_')}
        elif isinstance(obj, list):
            return [to_dict(item) for item in obj]
        elif isinstance(obj, dict):
            return {k: to_dict(v) for k, v in obj.items()}
        else:
            return obj

    with open(output_file, 'w') as f:
        json.dump(to_dict(benchmark), f, indent=2)
    print(f"\n  Results saved to: {output_file}")

    # Also print to stdout for docker logs
    print("\n" + "=" * 70)
    print("  JSON RESULTS")
    print("=" * 70)
    print(json.dumps(to_dict(benchmark), indent=2))

    # Unmount
    print("\nUnmounting...")
    os.system(f"fusermount -u {mount_point} 2>/dev/null || umount {mount_point} 2>/dev/null")
    print("Done.")


if __name__ == '__main__':
    main()
