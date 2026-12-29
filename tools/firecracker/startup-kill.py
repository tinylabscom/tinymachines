#!/usr/bin/env python3
"""Native Linux qualification: SIGKILL the owner during setup, never wait for READY.

With --readiness, run one case per invocation against a tm-vmm --lib test
binary, without VM inputs. Otherwise run the legacy VM sweep as an ordinary
KVM user with TM_FIRECRACKER and TM_FIRECRACKER_GUEST_DIR set, using the
native_firecracker test binary. Installs/builds nothing.
Returns failure for *any* surviving process, including a sandbox helper without
a VM. Distinguishes this stronger crash check from normal confirmed stop.
"""

import argparse
import ctypes
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time


def children(pid):
    result = set()
    # The Rust test and its launcher need not run on the main thread.
    for task in Path(f"/proc/{pid}/task").glob("*/children"):
        try:
            result.update(map(int, task.read_text().split()))
        except ProcessLookupError:
            pass
        except FileNotFoundError:
            pass
    return result


def reap():
    while True:
        try:
            if os.waitpid(-1, os.WNOHANG)[0] == 0:
                return False
        except ChildProcessError:
            return True


def kill_child(pid):
    # Caller owns this unreaped direct child; no other thread waits on it.
    fd = os.pidfd_open(pid)
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def cleanup():
    # In this dedicated subreaper every orphan is our child. Reap all levels:
    # killing an adopted monitor can itself leave an adopted namespace init.
    deadline = time.monotonic() + 5
    while True:
        if reap():
            return
        ours = children(os.getpid())
        if time.monotonic() >= deadline:
            raise RuntimeError(f"could not reap subprocesses: {sorted(ours)}")
        for pid in ours:
            # An unreaped direct child's pid cannot be reused.
            try:
                kill_child(pid)
            except ProcessLookupError:
                pass
        time.sleep(0.01)


def snapshot(pid):
    try:
        name = Path(f"/proc/{pid}/comm").read_text().strip()
        fds = [os.readlink(fd) for fd in Path(f"/proc/{pid}/fd").iterdir()]
    except OSError as err:
        return f"{pid}: could not inspect ({err})"
    return f"{pid}: {name}, kvm_fds={[fd for fd in fds if 'kvm' in fd]}"


def stopped_readiness_child(owner, deadline):
    while time.monotonic() < deadline and owner.poll() is None:
        for pid in children(owner.pid):
            status = Path(f"/proc/{pid}/status").read_text().splitlines()
            if any(line.startswith("State:") and line.split()[1] == "T" for line in status):
                fd = os.pidfd_open(pid)
                if pid in children(owner.pid) and not select.select([fd], [], [], 0)[0]:
                    return fd
                os.close(fd)
    raise RuntimeError("readiness child did not reach its requested pre-exec checkpoint")


def sweep(command, delay, point=None):
    with tempfile.TemporaryDirectory(prefix="tm-fc-kill-") as state:
        env = {**os.environ, "TMPDIR": state}
        env.pop("TM_TEST_STOP_READINESS", None)
        env.pop("TM_TEST_CHILD_ARM_POINT", None)
        arm_point = point in ("before-arm", "after-arm")
        if arm_point:
            env["TM_TEST_CHILD_ARM_POINT"] = point
        if point == "late":
            env["TM_TEST_STOP_READINESS"] = "1"
        owner = subprocess.Popen(
            command, env=env, stdout=subprocess.DEVNULL if point is None else None,
        )
        child_fd = None
        try:
            deadline = time.monotonic() + 10
            if point == "control":
                if owner.wait(timeout=10) != 0:
                    raise RuntimeError("readiness did not complete")
            else:
                if arm_point:
                    child_fd = stopped_readiness_child(owner, deadline)
                while not arm_point:
                    if owner.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("owner did not reach kill point")
                    if point == "late":
                        event = os.waitid(os.P_PID, owner.pid, os.WSTOPPED | os.WNOHANG)
                        if event and event.si_status == signal.SIGSTOP:
                            break
                    elif children(owner.pid):
                        # Observation, not a barrier: the child may already be past setup.
                        break
                if delay:
                    time.sleep(delay / 1000)
                kill_child(owner.pid)
                if owner.wait(timeout=5) != -signal.SIGKILL:
                    raise RuntimeError("owner did not die at the requested kill point")
                if arm_point:
                    if point == "before-arm":
                        # Only resume; never kill the child to manufacture success.
                        signal.pidfd_send_signal(child_fd, signal.SIGCONT)
                    if not select.select([child_fd], [], [], 1)[0]:
                        marker = (Path(state) / "lost-parent")
                        raise RuntimeError(f"child survived {point} owner death: "
                                           f"parent refusal={marker.exists() and marker.read_bytes() == b'!'}, "
                                           f"adoptees={[snapshot(p) for p in children(os.getpid())]}")
                    died = os.waitid(os.P_PIDFD, child_fd, os.WEXITED | os.WNOWAIT)
                    if point == "after-arm":
                        if (died.si_code, died.si_status) != (os.CLD_KILLED, signal.SIGKILL):
                            raise RuntimeError(f"armed child did not die by SIGKILL: {died}")
                    elif ((died.si_code, died.si_status) != (os.CLD_EXITED, 125)
                          or (Path(state) / "lost-parent").read_bytes() != b"!"):
                        raise RuntimeError(f"child did not exit on the post-arm parent check: {died}")
            # Let parent-death propagation finish, then inspect the whole tree,
            # not just the pid that last held the guest's boot stream.
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline:
                if reap():
                    return []
                time.sleep(0.01)
            pending = list(children(os.getpid()))
            seen = set()
            report = []
            while pending:
                pid = pending.pop()
                if pid not in seen:
                    seen.add(pid)
                    report.append(snapshot(pid))
                    pending.extend(children(pid))
            return report or ["waitpid still reported a child"]
        finally:
            if child_fd is not None:
                os.close(child_fd)
            if owner.poll() is None:
                kill_child(owner.pid)
                owner.wait(timeout=5)
            cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=100)
    parser.add_argument("--readiness", choices=["builtin", "namespaces"])
    parser.add_argument("--point", choices=["control", "first-observed", "before-arm", "after-arm", "late"])
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    binary = args.binary.resolve(strict=True)
    if bool(args.readiness) != bool(args.point):
        parser.error("supply both --readiness and --point")
    if args.point in ("before-arm", "after-arm") and args.readiness != "builtin":
        parser.error("arm checkpoints require the builtin readiness child")
    # Fail before launching an owner if this kernel/Python lacks pidfd signaling.
    fd = os.pidfd_open(os.getpid())
    try:
        signal.pidfd_send_signal(fd, 0)
    finally:
        os.close(fd)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER)")
    if args.readiness:
        if os.geteuid() == 0:
            parser.error("readiness qualification requires an ordinary user")
        name = f"backends::firecracker::confine::startup_tests::{args.readiness}"
        command = [binary, "--exact", name, "--ignored"]
        listing = subprocess.check_output([*command, "--list"], text=True)
        if f"{name}: test" not in listing.splitlines():
            parser.error(f"test binary does not contain {name}")
        survivors = sweep(command, 0, args.point)
        print(f"{args.readiness}/{args.point}: survivors={survivors}")
        return int(bool(survivors))
    command = [binary, "--exact", "native_guest_runs_the_app_and_shuts_down", "--ignored"]
    failures = 0
    for run in range(args.rounds):
        delay = (run * 17) % 131  # milliseconds after first fork; sample early and late setup
        survivors = sweep(command, delay)
        if survivors:
            failures += 1
            print(f"{delay} ms: survivors: {'; '.join(survivors)}", flush=True)
    print(f"{failures}/{args.rounds} owner kills left subprocesses")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
