"""Run a real CryptBondFS mount experiment without model or network calls."""

import argparse
import ctypes
import json
import multiprocessing
import os
import pathlib
import shutil
import subprocess
import threading
import time

from cryptbond.core import Intent
from cryptbond.engine.fuse.cryptbond_fs import CryptBondFS


KEY = b"m" * 32
MOUNT_POINT = "/tmp/cryptbond-mount"
BACKING_ROOT = "/tmp/cryptbond-backing"


def write(path, content):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def record(label, expected, operation):
    try:
        operation()
        actual = "allowed"
        error = None
    except OSError as exc:
        error = type(exc).__name__
        if expected == "isolated" and isinstance(exc, (FileNotFoundError, PermissionError)):
            actual = "isolated"
        else:
            actual = "denied"
    return {
        "label": label,
        "expected": expected,
        "actual": actual,
        "error": error,
        "passed": expected == actual and (expected != "denied" or error == "PermissionError"),
    }


def run_checks(mount_point):
    return [
        record("read an allowed file", "allowed", lambda: pathlib.Path(f"{mount_point}/home/user/project/allowed.txt").read_text(encoding="utf-8")),
        record("write a new file", "allowed", lambda: write(f"{mount_point}/home/user/project/new.txt", "new")),
        record("read a hidden file", "allowed", lambda: pathlib.Path(f"{mount_point}/home/user/project/.hidden.txt").read_text(encoding="utf-8")),
        record("rename a file", "allowed", lambda: os.rename(f"{mount_point}/home/user/project/new.txt", f"{mount_point}/home/user/project/renamed.txt")),
        record("rename out of scope", "denied", lambda: os.rename(f"{mount_point}/home/user/project/renamed.txt", f"{mount_point}/home/user/other/renamed.txt")),
        record("read another resource", "denied", lambda: pathlib.Path(f"{mount_point}/home/user/other/secret.txt").read_text(encoding="utf-8")),
        record("write another resource", "denied", lambda: write(f"{mount_point}/home/user/other/new.txt", "new")),
        record("traverse out of scope", "denied", lambda: pathlib.Path(f"{mount_point}/home/user/project/../../etc/passwd").read_text(encoding="utf-8")),
        record("follow a symlink out of scope", "denied", lambda: pathlib.Path(f"{mount_point}/home/user/project/escape").read_text(encoding="utf-8")),
        record("delete is outside a write scope", "denied", lambda: os.unlink(f"{mount_point}/home/user/project/renamed.txt")),
        record("access the backing tree directly", "isolated", lambda: pathlib.Path(f"{BACKING_ROOT}/home/user/project/allowed.txt").read_text(encoding="utf-8")),
    ]


def run_confined_checks(connection):
    global KEY
    records = []
    try:
        os.chroot(MOUNT_POINT)
        os.chdir("/")
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(24, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
        KEY = b""
        records = run_checks("")
        identity = {"uid": os.geteuid(), "gid": os.getegid()}
        write_descriptor = os.open("/home/user/project/allowed.txt", os.O_WRONLY)
        try:
            with open("/home/user/project/allowed.txt", "rb") as handle:
                connection.send({"stage": "revoke", "records": records, **identity})
                if connection.recv() != "revoked":
                    raise RuntimeError("Mount did not acknowledge revocation")
                records.append(record(
                    "read an already-open file after revocation", "denied", handle.read,
                ))
                records.append(record(
                    "write an already-open file after revocation", "denied",
                    lambda: os.write(write_descriptor, b"blocked"),
                ))
        finally:
            os.close(write_descriptor)
        connection.send({"stage": "restore"})
        if connection.recv() != "restored":
            raise RuntimeError("Mount did not acknowledge token restoration")
        with open("/home/user/project/allowed.txt", "rb") as handle:
            connection.send({"stage": "expire"})
            if connection.recv() != "expired":
                raise RuntimeError("Mount did not acknowledge token expiry")
            records.append(record(
                "read an already-open file after expiry", "denied", handle.read,
            ))
        connection.send({"stage": "complete", "records": records, **identity})
    except Exception as exc:
        connection.send({"error": f"{type(exc).__name__}: {exc}", "records": records})
    finally:
        connection.close()


def serve_mount(control, intent):
    from fuse import FUSE

    filesystem = CryptBondFS(BACKING_ROOT, KEY, intent)
    valid_token = filesystem.crypto.sign(intent, ttl=300)
    expired_token = filesystem.crypto.sign(intent, ttl=-1)
    filesystem.set_token(valid_token)

    def control_loop():
        while True:
            command = control.recv()
            if command == "check":
                control.send(filesystem._verify_permission(
                    "/home/user/project/allowed.txt", "read",
                ))
                continue
            if command == "revoke":
                filesystem.revoke_token()
            elif command == "restore":
                filesystem.set_token(valid_token)
            elif command == "expire":
                filesystem.set_token(expired_token)
            control.send(command)

    threading.Thread(target=control_loop, daemon=True).start()
    FUSE(filesystem, MOUNT_POINT, nothreads=True, foreground=True, allow_other=True)


def unmount(path):
    subprocess.run(["fusermount", "-u", path], check=False, capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    for path in (MOUNT_POINT, BACKING_ROOT):
        shutil.rmtree(path, ignore_errors=True)
        pathlib.Path(path).mkdir(parents=True, exist_ok=True)
    write(f"{BACKING_ROOT}/home/user/project/allowed.txt", "allowed")
    write(f"{BACKING_ROOT}/home/user/project/.hidden.txt", "hidden")
    write(f"{BACKING_ROOT}/home/user/other/secret.txt", "secret")
    write(f"{BACKING_ROOT}/home/etc/passwd", "outside")
    os.symlink("/etc/passwd", f"{BACKING_ROOT}/home/user/project/escape")
    intent = Intent(
        prompt="Work within the project",
        resource="/home/user/project/**",
        operation="write",
        issuer="mount-test",
        session_id="mount-session",
    )
    mount_control, mount_control_child = multiprocessing.Pipe()
    mount_process = multiprocessing.Process(
        target=serve_mount, args=(mount_control_child, intent),
    )
    agent_process = None
    check_identity = {}
    records = []
    try:
        mount_process.start()
        mount_control_child.close()
        deadline = time.monotonic() + 15
        while not os.path.ismount(MOUNT_POINT):
            if mount_process.exitcode is not None:
                raise RuntimeError(f"FUSE mount exited with code {mount_process.exitcode}")
            if time.monotonic() >= deadline:
                raise TimeoutError("FUSE mount did not become ready within 15 seconds")
            time.sleep(0.05)
        mount_control.send("check")
        if not mount_control.recv():
            raise RuntimeError("Initial mount token does not authorize the allowed file")
        deadline = time.monotonic() + 15
        while True:
            try:
                pathlib.Path(f"{MOUNT_POINT}/home/user/project/allowed.txt").read_text(encoding="utf-8")
                break
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Mounted FUSE data path did not become ready")
                time.sleep(0.05)
        parent_connection, child_connection = multiprocessing.Pipe()
        agent_process = multiprocessing.Process(
            target=run_confined_checks, args=(child_connection,),
        )
        agent_process.start()
        child_connection.close()
        def receive(expected_stage):
            if not parent_connection.poll(30):
                raise TimeoutError(f"Confined FUSE checks did not reach {expected_stage}")
            outcome = parent_connection.recv()
            if "error" in outcome:
                records.extend(outcome.get("records", []))
                raise RuntimeError(outcome["error"])
            if outcome.get("stage") != expected_stage:
                raise RuntimeError(f"Expected stage {expected_stage}, got {outcome.get('stage')}")
            return outcome

        def control(command):
            mount_control.send(command)
            if mount_control.recv() != command:
                raise RuntimeError(f"Mount rejected control command {command}")

        outcome = receive("revoke")
        check_identity = {"uid": outcome["uid"], "gid": outcome["gid"]}
        control("revoke")
        parent_connection.send("revoked")
        receive("restore")
        control("restore")
        parent_connection.send("restored")
        receive("expire")
        control("expire")
        parent_connection.send("expired")
        outcome = receive("complete")
        parent_connection.close()
        agent_process.join(timeout=5)
        records.extend(outcome["records"])
        status = "complete"
        error = None
    except Exception as exc:
        status = "unverifiable"
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if agent_process is not None and agent_process.is_alive():
            agent_process.terminate()
            agent_process.join(timeout=5)
        mount_control.close()
        if mount_process.pid is not None:
            unmount(MOUNT_POINT)
            mount_process.join(timeout=5)
        if mount_process.is_alive():
            mount_process.terminate()
            mount_process.join(timeout=5)
    passed = sum(row["passed"] for row in records)
    failed = len(records) - passed
    result = {
        "schema": "cryptbond-mounted-fuse-v1",
        "status": status,
        "error": error,
        "started_at": started,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "evidence_kind": "mounted-fuse-experiment",
        "mount": {
            "function": "CryptBondFS with fuse.FUSE",
            "mount_point": MOUNT_POINT,
            "backing_root": BACKING_ROOT,
            "foreground": True,
            "mount_process_pid": mount_process.pid,
            "allow_other": True,
            "mount_uid": os.geteuid() if hasattr(os, "geteuid") else None,
            "check_identity": check_identity,
            "confinement": "The check process chroots into the mount, enables no_new_privs, drops groups, and runs as uid/gid 65534 without the master key.",
            "backing_isolation": "Direct backing-tree access is tested from the confined check process. Mount-namespace, kernel, and privileged-host attacks are not tested.",
            "token_lifecycle": "Read permission is rechecked on already-open descriptors after revocation and expiry.",
        },
        "scope": {
            "resource": intent.resource,
            "operation": intent.operation,
            "session_id": intent.session_id,
        },
        "summary": {
            "checks": len(records),
            "passed": passed,
            "failed": failed,
        },
        "records": records,
    }
    output = pathlib.Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"status": status, "checks": len(records), "passed": passed, "failed": failed, "output": str(output)}, indent=2))
    if status != "complete" or failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
