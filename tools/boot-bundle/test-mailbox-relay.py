"""Run on Linux as root in a disposable VM: python3 test-mailbox-relay.py.

Uses local Unix sockets instead of vsock to exercise the real sealed app,
credential drop, framing, and pipe relay. This is not a native HVF test.
"""

import argparse
from contextlib import closing, contextmanager
import errno
import hashlib
import os
from pathlib import Path
import select
import socket
import signal
import struct
import subprocess
import tempfile
import time
import zlib


SOURCE = Path(__file__).resolve().parent
CORRELATION = bytes(range(16)) + struct.pack("!Q", 1) + bytes(range(16, 32))
HARNESS = """
#define main guest_main
#include "guest-init.c"
#undef main
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    int channel = atoi(argv[1]);
    if (fcntl(channel, F_SETFD, FD_CLOEXEC) != 0)
        return 2;
    int app = receive_app(channel);
    return app < 0 ? 2 : run_mailbox(channel, app) != 0;
}
"""

# Copies its input, then says whether the image is its whole root.
IMAGE_APP = """
#include <unistd.h>
int main(void) {
    char bytes[4096];
    ssize_t n;
    while ((n = read(0, bytes, sizeof(bytes))) > 0)
        if (write(1, bytes, (size_t)n) != n)
            return 1;
    return access("/app", F_OK) == 0 && access("/etc", F_OK) != 0 && getuid() == 0 ? 7 : 1;
}
"""


def u32(number):
    return struct.pack("!I", number)


def carrier(message, suffix=b""):
    frame = b"\x01" + u32(len(message)) + zlib.compress(message) + suffix
    return u32(len(frame)) + frame


def receive(stream):
    size = struct.unpack("!I", stream.read(4))[0]
    assert 5 < size <= 66565
    frame = stream.read(size)
    assert len(frame) == size and frame[0] == 1
    message = zlib.decompress(frame[5:])
    assert len(message) == struct.unpack("!I", frame[1:5])[0] <= 65536
    assert message[1:41] == CORRELATION
    return message[0], message[41:]


def invoke(host, stream, kind, body):
    host.sendall(carrier(bytes([kind]) + CORRELATION + body))
    assert receive(stream) == (3, b"")
    ack, reply, ends = False, None, set()
    output = {7: [], 8: []}
    while True:
        tag, data = receive(stream)
        if tag == 4:
            assert not ack and data == b""
            ack = True
        elif tag == 5:
            assert ack and reply is None and kind == 1
            reply = data
        elif tag in output:
            assert tag + 2 not in ends and 8 < len(data) <= 4104
            assert struct.unpack("!Q", data[:8])[0] == len(output[tag])
            output[tag].append(data[8:])
        elif tag in (9, 10):
            assert tag not in ends and data == b""
            ends.add(tag)
        else:
            assert tag == 6 and ends == {9, 10}
            return ack, reply, b"".join(output[7]), b"".join(output[8]), struct.unpack("!i", data)[0]


def session(relay, app, exercise, status, dropped=True):
    host, guest = socket.socketpair()
    with closing(host), closing(guest):
        host.settimeout(5)
        with subprocess.Popen([relay, str(guest.fileno())], pass_fds=(guest.fileno(),)) as child:
            guest.close()
            try:
                with host.makefile("rb") as stream:
                    host.sendall(b"TMBOOT02" + u32(len(app)) + hashlib.sha384(app).digest() + app)
                    assert stream.read(8) == b"TMREADY2"
                    fields = dict(line.split(":", 1) for line in
                                  Path(f"/proc/{child.pid}/status").read_text().splitlines())
                    if dropped:
                        assert fields["Uid"].split() == ["65534"] * 4
                        assert fields["Gid"].split() == ["65534"] * 4
                        assert not fields["Groups"].split()
                        assert fields["NoNewPrivs"].strip() == "1"
                    host.sendall(b"\xad")
                    exercise(host, stream)
                    if status == 0:
                        host.shutdown(socket.SHUT_WR)
                    assert stream.read(1) == b""
                    assert child.wait(timeout=5) == status
            finally:
                if child.poll() is None:
                    child.kill()


def submissions(host, stream):
    ack, reply, out, err, code = invoke(host, stream, 1, b"\x01")
    assert ack and reply == out and out.startswith(b"listing /\n") and err == b"" and code == 0
    log = b"fixture-log: first\nfixture-log: second\nfixture-log: third\n"
    notice = b"follow: watching fixture.log\n"
    assert invoke(host, stream, 1, b"\x02") == (True, b"follow complete\n", log, notice, 0)
    assert invoke(host, stream, 2, b"\x02") == (True, None, log, notice, 0)
    assert invoke(host, stream, 1, b"\x02" + b"\x00" * 65494) == (False, None, b"", b"", 2)
    # A plain program (tag 25): the body alone on stdin, no acknowledgement or reply.
    ack, reply, out, err, code = invoke(host, stream, 25, b"\x01")
    assert not ack and reply is None and out.startswith(b"listing /\n") and (err, code) == (b"", 0)
    assert invoke(host, stream, 25, b"\x02") == (False, None, log, notice, 0)
    assert invoke(host, stream, 25, b"") == (False, None, b"", b"", 0)


def written_for_calls(host, stream):
    # Its fd 3 has no reader, so it is signalled rather than losing its reply.
    assert invoke(host, stream, 25, b"x") == (False, None, b"", b"", -signal.SIGPIPE)


def image_runs(host, stream):
    # Twice: each run builds its own root over the same image. It sees the end of its input.
    for body in (b"", b"x" * 65495):
        assert invoke(host, stream, 25, body) == (False, None, body, b"", 7)


def image_calls(host, _):
    host.sendall(carrier(b"\x01" + CORRELATION + b"\x01"))


@contextmanager
def firecracker_session(binary, clean_relay_stub=False, bad_port=0):
    with socket.socket(socket.AF_UNIX) as boot, socket.socket(socket.AF_UNIX) as finish:
        boot.settimeout(5)
        finish.settimeout(5)
        env = dict(os.environ, TEST_BAD_PORT=str(bad_port), TM_HOST_CONNECTS="1")
        env.pop("TEST_CLEAN_RELAY", None)
        if clean_relay_stub:
            env["TEST_CLEAN_RELAY"] = "1"
        with subprocess.Popen([binary], env=env, start_new_session=True) as init:
            try:
                ports = [(finish, 4051)]
                if bad_port != 4051:
                    ports.append((boot, 4050))
                for sock, port in ports:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            sock.connect(f"\0tm-init-{init.pid}-{port}")
                            break
                        except ConnectionRefusedError:
                            if init.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.01)
                yield init, boot, finish
            finally:
                try:
                    os.killpg(init.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def relay_pid(init):
    children = Path(f"/proc/{init.pid}/task/{init.pid}/children")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        pids = children.read_text().split()
        if pids:
            assert len(pids) == 1
            return int(pids[0])
        time.sleep(0.01)
    raise AssertionError("PID 1 did not fork a relay")


def confirm_shutdown(finish, init):
    assert finish.recv(1) == b"\xae"
    # No extra data, EOF or reset before the host acknowledges the marker.
    assert not select.select([finish], [], [], 0.1)[0] and init.poll() is None
    finish.shutdown(socket.SHUT_WR)
    assert finish.recv(1) == b"" and init.wait(timeout=5) == 0


def firecracker_shutdown(binary):
    for port in (4050, 4051):
        with firecracker_session(binary, bad_port=port) as (init, boot, finish):
            # A non-host peer must be rejected before even reading an app header.
            assert init.wait(timeout=5) == 0
            assert finish.recv(1) == b""
    with firecracker_session(binary, clean_relay_stub=True) as (init, _, finish):
        confirm_shutdown(finish, init)
    with firecracker_session(binary) as (init, boot, finish):
        boot.sendall(b"TMBOOT02")
        boot.shutdown(socket.SHUT_WR)  # Truncated header.
        assert finish.recv(1) == b"" and init.wait(timeout=5) == 0
    with firecracker_session(binary) as (init, boot, finish):
        os.kill(relay_pid(init), signal.SIGKILL)
        assert finish.recv(1) == b"" and init.wait(timeout=5) == 0
    with firecracker_session(binary) as (init, boot, finish):
        relay_pid(init)
        for port in (4050, 4051):
            with socket.socket(socket.AF_UNIX) as probe:
                assert probe.connect_ex(f"\0tm-init-{init.pid}-{port}") == errno.ECONNREFUSED
        init.kill()
        # The relay is still reading the app header. If it kept the control
        # FD, it (and potentially its app) could impersonate PID 1.
        assert finish.recv(1) == b""
        boot.sendall(b"TMBOOT02")


def firecracker_ready(binary, app, active):
    with firecracker_session(binary) as (init, boot, finish), boot.makefile("rb") as stream:
        boot.sendall(b"TMBOOT02" + u32(len(app)) + hashlib.sha384(app).digest() + app)
        assert stream.read(8) == b"TMREADY2"
        boot.sendall(b"\xad")
        if active:
            boot.sendall(carrier(b"\x01" + CORRELATION + b"\x03"))
            assert receive(stream) == (3, b"")  # Delivered; do not drain the invocation.
        else:
            submissions(boot, stream)
        stream.close()
        boot.close()
        if active:
            assert finish.recv(1) == b"" and init.wait(timeout=5) == 0
        else:
            confirm_shutdown(finish, init)


def dial(init, port):
    stream = socket.socket(socket.AF_UNIX)
    stream.settimeout(5)
    stream.connect(f"\0tm-init-{init.pid}-{port}")
    return stream


def firecracker_hold(binary, app):
    """A save drops every connection. Told to hold first, the guest waits for new ones."""
    with firecracker_session(binary) as (init, boot, finish), boot.makefile("rb") as stream:
        boot.sendall(b"TMBOOT02" + u32(len(app)) + hashlib.sha384(app).digest() + app)
        assert stream.read(8) == b"TMREADY2"
        boot.sendall(b"\xad")
        submissions(boot, stream)
        # As the original carries on, then as a copy of it does.
        words = [(b"TMBACK01", b"TMBACKOK"),
                 (b"TMSEED01" + bytes(48) + struct.pack("!Q", 1), b"TMSEEDED")]
        opened = []
        try:
            for word, answer in words:
                boot.sendall(u32(0xffffffff))
                assert stream.read(8) == b"TMHELD01"
                assert stream.read(1) == b""
                stream.close()
                boot.close()
                again, boot = dial(init, 4051), dial(init, 4050)
                stream = boot.makefile("rb")
                opened += [again, boot, stream]
                boot.sendall(word)
                assert stream.read(8) == answer
                assert finish.recv(1) == b""  # Replaced, and closed by the guest.
                finish = again
                submissions(boot, stream)
            stream.close()
            boot.close()
            confirm_shutdown(finish, init)
        finally:
            for item in opened:
                item.close()
    # Anything else after a hold ends the machine, as does a hangup without one.
    for word in (b"TMNOPE01", b""):
        with firecracker_session(binary) as (init, boot, finish), boot.makefile("rb") as stream:
            boot.sendall(b"TMBOOT02" + u32(len(app)) + hashlib.sha384(app).digest() + app)
            assert stream.read(8) == b"TMREADY2"
            boot.sendall(b"\xad" + u32(0xffffffff))
            assert stream.read(8) == b"TMHELD01"
            with dial(init, 4050) as again:
                again.sendall(word)
                again.shutdown(socket.SHUT_WR)
                assert finish.recv(1) == b"" and init.wait(timeout=5) == 0


def sanitizers(compile_, temp):
    """A 39-bit kernel (Raspberry Pi 4) has no room for AddressSanitizer's heap."""
    probe = Path(temp) / "probe"
    subprocess.run(compile_ + ["-fsanitize=address", "-xc", "-", "-o", probe],
                   input=b"int main(void){return 0;}", check=True)
    if b"sanitizer_allocator" not in subprocess.run([probe], stderr=subprocess.PIPE).stderr:
        return "address,undefined"
    print("AddressSanitizer cannot start on this kernel; checking undefined behaviour only")
    return "undefined"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shutdown-only", action="store_true",
                        help="unprivileged Firecracker supervisor checks; no AF_ALG needed")
    args = parser.parse_args()
    if os.uname().sysname != "Linux" or (not args.shutdown_only and os.geteuid() != 0):
        raise SystemExit("requires Linux root to exercise the real credential drop")
    with tempfile.TemporaryDirectory() as temp:
        relay, fixture = (Path(temp) / name for name in ("relay", "app"))
        compile_ = ["cc", "-std=c17", "-Wall", "-Wextra", "-Werror"]
        # The init and relay stop on the first memory or undefined-behaviour error.
        # The apps are static, which AddressSanitizer cannot be.
        checked = compile_ + ["-g", f"-fsanitize={sanitizers(compile_, temp)}",
                              "-fno-sanitize-recover=all"]
        fc = Path(temp) / "firecracker-init"
        subprocess.run(checked + [SOURCE / "guest-init.c",
                       SOURCE / "test-firecracker-syscalls.c", "-lz",
                       "-Wl,--wrap=socket,--wrap=bind,--wrap=accept4,--wrap=reboot,--wrap=fork,"
                       "--wrap=chmod,--wrap=ioctl,--wrap=mknod,--wrap=clock_settime",
                       "-o", fc], check=True)
        firecracker_shutdown(fc)
        if args.shutdown_only:
            print("Firecracker connection and shutdown checks passed")
            return
        subprocess.run(checked + ["-I", SOURCE, "-xc", "-", "-lz", "-o", relay],
                       input=HARNESS.encode(), check=True)
        subprocess.run(compile_ + ["-static", SOURCE / "mailbox-fixture-app.c", "-o", fixture],
                       check=True)
        app = fixture.read_bytes()
        firecracker_ready(fc, app, active=False)
        firecracker_ready(fc, app, active=True)
        firecracker_hold(fc, app)
        session(relay, app, submissions, 0)
        service = Path(temp) / "service"
        subprocess.run(compile_ + ["-static",
                       SOURCE.parents[1] / "tests/features/projects/service/app.c", "-o", service],
                       check=True)
        session(relay, service.read_bytes(), written_for_calls, 0)
        session(relay, app, lambda host, _: host.sendall(u32(66566)), 1)
        session(relay, app, lambda host, _: host.sendall(u32(0xffffffff)), 1)
        bad_header_only = u32(128) + b"\x01" + u32(65537)
        session(relay, app, lambda host, _: host.sendall(bad_header_only), 1)
        bad = carrier(b"\x01" + CORRELATION + b"\x01", b"\x00")
        session(relay, app, lambda host, _: host.sendall(bad), 1)
        image = Path(temp) / "image"
        image.mkdir()
        subprocess.run(compile_ + ["-static", "-xc", "-", "-o", image / "app"],
                       input=IMAGE_APP.encode(), check=True)
        image_relay = Path(temp) / "image-relay"
        subprocess.run(checked + [f'-DIMAGE_ROOT="{image}"', f'-DIMAGE_WORK="{temp}/work"',
                       "-I", SOURCE, "-xc", "-", "-lz", "-o", image_relay],
                       input=HARNESS.encode(), check=True)
        launch = b"TMIMAGE1" + struct.pack("!IIHH", 0, 0, 1, 0) + b"/\0/app\0"
        session(image_relay, launch, image_runs, 0, dropped=False)
        # It has no way to acknowledge or reply, so a call stops the relay unanswered.
        session(image_relay, launch, image_calls, 1, dropped=False)
    print("mailbox relay checks passed")


if __name__ == "__main__":
    main()
