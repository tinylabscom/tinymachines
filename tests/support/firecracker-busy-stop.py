"""Linux-only driver, invoked by the signed firecracker_cli tests in a private cwd."""

import ctypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


CLI = [sys.argv[1], "--json", "machine"]
CHILDREN = Path("/proc/thread-self/children")
STOP_SECONDS = 10


def cli(*args, timeout, success=True):
    result = subprocess.run(CLI + list(args), stdout=subprocess.PIPE, timeout=timeout)
    assert (result.returncode == 0) == success, (args, result)
    return json.loads(result.stdout)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("qualification deadline elapsed")
    return seconds


def live_children():
    # A subreaper also adopts terminated namespace helpers. waitpid(pid)
    # reaps a zombie atomically; zero means this direct child is still live.
    return [
        pid for pid in map(int, CHILDREN.read_text().split())
        if os.waitpid(pid, os.WNOHANG)[0] == 0
    ]


def require_no_live_children():
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            raise AssertionError("live descendant left after stop")


def pin_payload(owner):
    # The owner was adopted by this subreaper. Only inspect its descendants;
    # other VMs may be running under the same uid on the qualification host.
    pending = [owner]
    seen = set()
    found = []
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        proc = Path(f"/proc/{pid}")
        for entry in (proc / "task").glob("*/children"):
            pending.extend(map(int, entry.read_text().split()))
        if (proc / "comm").read_text().strip() == "firecracker":
            found.append(pid)
    pid, = found
    fd = os.pidfd_open(pid)
    if select.select([fd], [], [], 0)[0]:
        os.close(fd)
        raise AssertionError("payload exited before broker death")
    return fd


def qualify():
    # Adopt only this test's descendants, even across setsid/PID namespaces.
    # Then ECHILD after reaping the owner proves there is no orphan VMM.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER)")
    scratch = Path("vm-state").absolute()
    scratch.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(scratch)
    run = None
    call = None
    try:
        start = cli("run", "--detach", "app.tinymachine", "--config", "run.toml", timeout=40)
        assert start["status"] == "running", start
        run = start["run_id"]
        owner, = live_children()
        record = Path(os.environ["TINYMACHINES_HOME"]) / "state" / "runs" / run / "run.json"
        socket = Path(json.loads(record.read_text())["socket"])
        assert socket.is_socket(), socket

        call = subprocess.Popen(CLI + ["call", run], stdout=subprocess.PIPE)
        deadline = time.monotonic() + 10
        while True:
            logs = cli("logs", run, timeout=remaining(deadline))
            stdout = "".join(c["text"] for c in logs["output"] if c["source"] == "stdout")
            assert call.poll() is None, "call ended before stop"
            if stdout == "busy: working\n":
                break
            time.sleep(0.02)

        started = time.monotonic()
        deadline = started + STOP_SECONDS
        if sys.argv[2] == "kill-owner":
            fd = pin_payload(owner)
            try:
                os.kill(owner, signal.SIGKILL)
                assert select.select([fd], [], [], remaining(deadline))[0], "VMM survived owner"
                _, status = os.waitpid(owner, 0)
                assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
                call.communicate(timeout=remaining(deadline))
                assert call.returncode != 0, "lost call reported success"
                while live_children():
                    remaining(deadline)
                    time.sleep(0.01)
                require_no_live_children()
                assert not record.with_name("result.json").exists(), "dead owner sealed a result"
                print(json.dumps({"run": run, "payload_exited": True,
                                  "stop_seconds": time.monotonic() - started}))
                return
            finally:
                os.close(fd)
        assert sys.argv[2] == "stop"
        stop = cli("stop", run, timeout=remaining(deadline), success=False)
        assert stop["status"] == "unconfirmed_stop", stop
        reply = json.loads(call.communicate(timeout=remaining(deadline))[0])
        assert call.returncode != 0 and reply["status"] == "unknown" and "reply" not in reply, reply
        assert reply["outcome"] == {"kind": "unknown", "reason": "interrupted"}, reply
        while True:
            pid, status = os.waitpid(owner, os.WNOHANG)
            if pid:
                assert os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0, status
                break
            remaining(deadline)
            time.sleep(0.01)
        elapsed = time.monotonic() - started
        assert elapsed <= STOP_SECONDS, elapsed
        require_no_live_children()
        assert not socket.parent.exists(), socket
        assert not list(scratch.iterdir()), scratch
        assert json.loads(record.with_name("result.json").read_text())["state"] == "failed"
        print(json.dumps({"run": run, "call": reply["attempt_id"], "stop_seconds": elapsed}))
    finally:
        # Failure cleanup only; never use cleanup as evidence that stop worked.
        if run is not None and CHILDREN.read_text().strip():
            try:
                subprocess.run(CLI + ["stop", run], stdout=subprocess.DEVNULL, timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if call is not None and call.poll() is None:
            call.kill()
            call.wait(timeout=2)
        deadline = time.monotonic() + 5
        while children := CHILDREN.read_text().split():
            remaining(deadline)
            for pid in map(int, children):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, os.WNOHANG)
            time.sleep(0.01)


if __name__ == "__main__":
    qualify()
