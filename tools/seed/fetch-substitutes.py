#!/usr/bin/env python3
"""Fetch the signed cache.nixos.org substitutes a planned build needs.

usage: fetch-substitutes.py BASE_DRV_PATH_FILE GRAPH_JSON NEW_CACHE_DIR
Reads the output of jobs/plan-base.sh and writes a binary cache directory the
seed can use offline. Only the derivations that cache.nixos.org does not have
are left for the seed to build. Nothing here is trusted: Nix in the seed checks
every path's signature and hash against the cache.nixos.org key."""
import concurrent.futures, json, os, sys, urllib.error, urllib.request

CACHE = "https://cache.nixos.org"

def get(url):
    try:
        with urllib.request.urlopen(url) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise

def narinfo(path):
    text = get(f"{CACHE}/{path[len('/nix/store/'):][:32]}.narinfo")
    return None if text is None else text.decode()

def plan(root, graph):
    """Breadth first: substitute what the cache has, else build from its inputs."""
    owners = {o["path"]: drv for drv, d in graph.items() for o in d["outputs"].values() if "path" in o}
    build, found, seen = set(), {}, set()
    def inputs(drv):
        build.add(drv)
        return [graph[name]["outputs"][out]["path"]
                for name, spec in graph[drv]["inputDrvs"].items() for out in spec["outputs"]]
    wanted = inputs(root)
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        while wanted:
            batch = sorted(set(wanted) - seen)
            seen.update(batch)
            wanted = []
            for path, info in zip(batch, pool.map(narinfo, batch)):
                if info is None:
                    if path not in owners:
                        sys.exit(f"{path} is not cached and no derivation builds it")
                    if owners[path] not in build:
                        wanted += inputs(owners[path])
                    continue
                found[path] = dict(line.split(": ", 1) for line in info.splitlines())
                found[path]["text"] = info
                wanted += [f"/nix/store/{ref}" for ref in found[path].get("References", "").split()]
    return build, found

def download(out, entry):
    url = entry["URL"]
    if not url.startswith("nar/") or ".." in url:
        sys.exit(f"refusing cache URL {url}")
    data = get(f"{CACHE}/{url}")
    # A short read raises. FileSize is unsigned and goes stale when the cache
    # recompresses a file, so it is not compared.
    if data is None:
        sys.exit(f"{url} is missing from the cache")
    with open(f"{out}/{url}", "wb") as f:
        f.write(data)

def main(root_file, graph_file, out):
    graph = json.load(open(graph_file))
    build, found = plan(open(root_file).read().strip(), graph.get("derivations", graph))
    os.mkdir(out)
    os.mkdir(f"{out}/nar")
    open(f"{out}/nix-cache-info", "w").write("StoreDir: /nix/store\n")
    for path, entry in found.items():
        open(f"{out}/{path[len('/nix/store/'):][:32]}.narinfo", "w").write(entry["text"])
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda entry: download(out, entry), found.values()))
    print(f"{len(found)} paths, {sum(int(e['FileSize']) for e in found.values())} bytes; "
          f"{len(build)} derivations left to build:")
    for drv in sorted(build):
        print(" ", drv[44:])

if __name__ == "__main__":
    main(*sys.argv[1:])
