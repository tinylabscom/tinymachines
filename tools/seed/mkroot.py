#!/usr/bin/env python3
"""Assemble the seed's offline root filesystem: Nix plus the libraries it needs.

usage: mkroot.py PACKAGE_DIR NEW_OUT_DIR JOB_SCRIPT [FILE...]
JOB_SCRIPT becomes /seed-run; each FILE is copied to /src.
PACKAGE_DIR holds the Alpine aarch64 packages of the seed set in tools/pins.txt; each
must match its pinned SHA-256 before it is extracted. Every pin was checked against
the size and control-stream checksum in Alpine's APKINDEX, whose RSA signature
(SHA-1, Alpine's scheme) verified with openssl against the key published at
alpinelinux.org, not the CDN mirror. Writes root.ext4. The root is a bootstrap tool, never shipped."""
import hashlib, os, shutil, subprocess, sys, time
package_dir, out, job, *sources = sys.argv[1:]
here = os.path.dirname(os.path.abspath(__file__))
listed = subprocess.run(["bash", f"{here}/alpine.sh", "seed"], capture_output=True, text=True, check=True).stdout
pins = dict(line.split() for line in listed.splitlines())
os.mkdir(out)
root = f"{out}/root"
os.mkdir(root)
for name, pin in sorted(pins.items()):
    with open(f"{package_dir}/{name}", "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != pin:
            sys.exit(f"{name} does not match its pinned SHA-256")
    subprocess.run(["bsdtar", "-xf", f"{package_dir}/{name}", "-C", root, "--exclude", ".*"], check=True)

# Busybox applets are symlinks its package script would create on the target.
for line in open(f"{root}/etc/busybox-paths.d/busybox"):
    link = f"{root}/{line.strip().lstrip('/')}"
    if line.strip() and not os.path.lexists(link):
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink("/bin/busybox", link)

# One user, no sandbox: the seed is a throwaway VM with nothing else in it.
for d in ("tmp", "proc", "sys", "dev", "nix/store", "nix/var", "build", "etc/nix", "root"):
    os.makedirs(f"{root}/{d}", exist_ok=True)
os.chmod(f"{root}/tmp", 0o1777)
open(f"{root}/etc/nix/nix.conf", "w").write(
    "build-users-group =\nsandbox = false\nsubstitute = false\nexperimental-features = nix-command flakes\n")
shutil.copy(job, f"{root}/seed-run")
# The guest has no clock; signature checks need the time the image was made.
open(f"{root}/now", "w").write(f"{int(time.time())}\n")
os.makedirs(f"{root}/src")
with open(f"{root}/src/packages.txt", "w") as f:
    f.write(listed)
for source in [f"{here}/jobs/lib.sh", f"{here}/jobs/base-recipe.sh", *sources]:
    shutil.copy(source, f"{root}/src/")
used = int(subprocess.run(["du", "-sk", root], capture_output=True, text=True, check=True).stdout.split()[0])
size_mib = used // 1024 * 5 // 4 + 64
subprocess.run(["/opt/homebrew/opt/e2fsprogs/sbin/mke2fs", "-q", "-t", "ext4", "-L", "root",
                "-E", "root_owner=0:0", "-d", root, f"{out}/root.ext4", f"{size_mib}m"], check=True)
print("root.ext4:", os.path.getsize(f"{out}/root.ext4"), "bytes,", len(pins), "packages")
