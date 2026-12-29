#!/usr/bin/env python3
"""Collect the source of every GPL, LGPL or MPL package among some Alpine .apk files.

usage: apk-sources.py OUT_DIR HAVE_FILE APK...
Writes OUT_DIR/source-ORIGIN-VERSION-COMMIT.tar (Alpine's build recipe, patches and
every upstream archive it lists), skipping names in HAVE_FILE. Nothing downloaded
is executed; upstream archives must match the recipe's SHA-512.
"""
import hashlib, io, pathlib, re, sys, tarfile, urllib.error, urllib.parse, urllib.request

APORTS = "https://gitlab.alpinelinux.org/alpine/aports/-/archive"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles"
BRANCHES = ("edge", "v3.24", "v3.23", "v3.22")


def package_info(apk):
    with tarfile.open(apk, "r:gz", ignore_zeros=True) as archive:
        for member in archive:
            if member.name == ".PKGINFO":
                text = archive.extractfile(member).read().decode()
                return dict(l.split(" = ", 1) for l in text.splitlines() if " = " in l)
    sys.exit(f"{apk}: no .PKGINFO")


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "apk-sources"})
    try:
        with urllib.request.urlopen(request) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def recipe(origin, commit):
    for repo in ("main", "community", "testing"):
        data = fetch(f"{APORTS}/{commit}/aports.tar.gz?path={repo}/{origin}")
        if not data:
            continue
        files = {}
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                if member.isfile():
                    files[pathlib.PurePosixPath(member.name).name] = archive.extractfile(member).read()
        if "APKBUILD" in files:
            return files
    sys.exit(f"no recipe for {origin} at {commit}")


def source(origin, commit):
    files = recipe(origin, commit)
    block = re.search(r'^sha512sums="(.*?)"', files["APKBUILD"].decode(), re.M | re.S)
    sums = re.findall(r"^([0-9a-f]{128})\s+(\S+)$", block.group(1) if block else "", re.M)
    for digest, name in sums:
        data = files.get(name)
        for branch in BRANCHES:
            if data is not None:
                break
            data = fetch(f"{DISTFILES}/{branch}/{urllib.parse.quote(name)}")
        if data is None or hashlib.sha512(data).hexdigest() != digest:
            sys.exit(f"{origin}: no copy of {name} matching the recipe")
        files[name] = data
    return files


def main(out, have, apks):
    have = set(pathlib.Path(have).read_text().split())
    wanted = {}
    for apk in apks:
        info = package_info(apk)
        if re.search(r"GPL|MPL", info["license"]):
            wanted[info["origin"], info["pkgver"], info["commit"]] = None
    for origin, version, commit in sorted(wanted):
        name = f"source-{origin}-{version}-{commit[:8]}.tar"
        if name in have:
            continue
        partial = pathlib.Path(out, name + ".partial")
        with tarfile.open(partial, "w") as archive:
            for path, data in sorted(source(origin, commit).items()):
                member = tarfile.TarInfo(f"{origin}-{version}/{path}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        partial.rename(pathlib.Path(out, name))
        print(name, flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
