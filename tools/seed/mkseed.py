#!/usr/bin/env python3
"""Assemble the bootstrap seed from an extracted Alpine linux-virt package.

usage: mkseed.py LINUX_VIRT.apk NEW_OUT_DIR
The package must match the SHA-256 in tools/pins.txt before
anything is extracted. To change that pin, check the new package's size and
control-stream checksum against the APKINDEX and the APKINDEX RSA signature
against Alpine's published key. Writes Image, seed.cpio (init plus the decompressed module
closure) and disk.ext4. The seed runs Nix once to build our own kernel; nothing
here is shipped."""
import gzip, hashlib, os, struct, subprocess, sys
PINNED_SHA256 = subprocess.run(["bash", f"{os.path.dirname(os.path.abspath(__file__))}/alpine.sh", "virt"],
                               capture_output=True, text=True, check=True).stdout.split()[1]
package, out = sys.argv[1:3]
with open(package, "rb") as f:
    if hashlib.sha256(f.read()).hexdigest() != PINNED_SHA256:
        sys.exit("linux-virt package does not match the pinned SHA-256")
os.mkdir(out)
apk = f"{out}/apk"
os.mkdir(apk)
subprocess.run(["bsdtar", "-xf", package, "-C", apk, "lib/modules", "boot"], check=True)
version = os.listdir(f"{apk}/lib/modules")[0]
moddir = os.path.realpath(f"{apk}/lib/modules/{version}")

# The kernel is an EFI zboot image around a gzip-compressed Image.
boot = open(f"{apk}/boot/vmlinuz-virt", "rb").read()
offset, size = struct.unpack_from("<II", boot, 8)
assert boot[0x18:0x1c] == b"gzip"
open(f"{out}/Image", "wb").write(gzip.decompress(boot[offset:offset + size]))

# Dependency order from modules.dep: each module after everything it needs.
deps = {}
for line in open(f"{moddir}/modules.dep"):
    name, _, rest = line.strip().partition(":")
    deps[name] = rest.split()
order = []
def visit(name):
    if name not in order:
        for dep in deps[name]:
            visit(dep)
        order.append(name)
for wanted in ("virtio_mmio", "virtio_blk", "ext4", "vmw_vsock_virtio_transport"):
    visit(next(n for n in deps if os.path.basename(n).startswith(wanted + ".ko")))

subprocess.run(["zig", "cc", "-target", "aarch64-linux-musl", "-static", "-Os",
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "init.c"),
                "-o", f"{out}/init"], check=True, env={**os.environ, "ZIG_GLOBAL_CACHE_DIR": f"{out}/zig"})

def newc(entries):
    blob = b""
    for ino, (name, mode, data) in enumerate(entries, 1):
        raw = name.encode() + b"\0"
        blob += (b"070701" + b"".join(b"%08x" % v for v in
                 (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)) + raw)
        blob += b"\0" * (-len(blob) % 4) + data
        blob += b"\0" * (-len(blob) % 4)
    trailer = b"TRAILER!!!\0"
    blob += b"070701" + b"".join(b"%08x" % v for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer), 0)) + trailer
    return blob + b"\0" * (-len(blob) % 4)

entries = [("init", 0o100755, open(f"{out}/init", "rb").read()), ("dev", 0o040755, b""), ("modules", 0o100644, b"")]
paths = []
for n, name in enumerate(order):
    path = f"/m{n:02}.ko"
    paths.append(path)
    module = os.path.realpath(os.path.join(moddir, name))
    if os.path.commonpath([moddir, module]) != moddir or not os.path.isfile(module):
        sys.exit("module path escapes the package")
    entries.append((path[1:], 0o100644, gzip.open(module).read()))
entries[2] = ("modules", 0o100644, "".join(p + "\n" for p in paths).encode())
open(f"{out}/seed.cpio", "wb").write(newc(entries))
subprocess.run(["/opt/homebrew/opt/e2fsprogs/sbin/mke2fs", "-q", "-t", "ext4", "-L", "seed",
                f"{out}/disk.ext4", "4m"], check=True)
print("modules:", " ".join(os.path.basename(n).split(".")[0] for n in order))
