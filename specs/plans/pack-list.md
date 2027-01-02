# Official pack list and packs by URL

Status: approved by the owner. Tasks: `pack-list-tasks.md`.

## Why

Every official pack release needs a `tinymachines` change, because the list is
`PUBLISHED` in `crates/tm-client/src/packs.rs`. The list belongs to
`tinymachines-packs`. Using a pack should need no extra flags or configuration.

## Approaches

| Approach | Trade-off |
| --- | --- |
| **Plain list in the packs repository (chosen)** | Small. Write access to its `main` can point at another officially signed pack, never a forged one |
| Signed list | Needs a new signed format, and expiry or version state to stop an old list being replayed |
| Full registry | A service to run and secure |

## The list

`index-v1.toml` at the root of `tinymachines-packs`, read from `main` over HTTPS.
A change older programs cannot read, or a pack they or their machine bases cannot
run, goes in `index-v2.toml`, and `index-v1.toml` keeps what they can. A base made by
`just builder` is not rebuilt when `tinymachine` is upgraded, so such a machine can
still be given a pack that fails to boot (my call: accepted, not detected).

```toml
[[pack]]
name = "python"
version = "3.14.11-r3"
arch = "aarch64"
url = "https://github.com/tinylabscom/tinymachines-packs/releases/download/python/3.14.11-r3/python-aarch64.tinypack"
size = 67119318
sha384 = "25e4…"
```

The list is read up to 64 KiB. For one name and architecture it is newest first:
the first entry wins. An entry no pack has, such as one with a missing field, an
impossible size or unprintable text, is skipped; a document that is not a list is
refused whole. `PUBLISHED` is deleted; the official key ID stays
built in.

A listed download is installed only if its size and digest match the list, and
its signed manifest has the official publisher and key, and the listed name,
version and architecture.

## When it is checked

- `machine run`, `build` and `package seal` treat packs alike, including those a
  project names in `packs` (my call; only `machine run` downloads today).
- With nothing installed under the name, the list is always fetched.
- With a listed pack installed, it is fetched if the last try was more than 24
  hours ago. A failed fetch or download counts as a try, so an offline machine does
  not try on every run.
- `package search` always fetches it.
- The kept copy and its time live under the local state directory.

Only a pack installed from the list is updated. A file beside it records that, so one installed
by an earlier release, even by name, stays until its entry is removed. One the owner installed with
`package install` or from a file stays as it is, including an official one.

Such a pack is replaced when the list names a **higher** signed
version. Versions compare as their runs of digits, left to right. A lower or
equal version never replaces it, so editing the list cannot downgrade a machine
that already has a pack. A first install takes whatever the list names.

Each replacement says what it changed, on standard error. If the check or the
download fails, the installed pack runs. With nothing installed, it is an error.

Machines already sealed into a `.tinymachine` do not change.

## Packs by URL

`--pack https://…/tools.tinypack`, optionally ending `#<publisher key ID>`.

- A URL is recognised before the `.tinypack` file rule. It is accepted on the
  command line only, never from a project, which still cannot enrol a publisher.
- Trust is per publisher, as now: one yes covers that publisher's other packs.
- At a terminal, an unknown publisher is asked about once. The question uses the
  controlling terminal, so piping input into the program still works.
- A key ID in the URL that matches the pack is a yes, as `--key` is now.
- With no terminal, or with `--json`, an unknown publisher needs the key ID in the
  URL or `--key`. A trusted one needs neither.
- A key ID in the URL must match the pack, whether or not the publisher is
  already trusted.
- An installed URL is not downloaded again. A URL says nothing about versions, so
  checking one would mean fetching the whole pack; a new release has a new URL.
- A URL pack never answers to a bare name.
- The download is bounded by the largest pack the format allows.

## Bare names

A name means what the owner installed under it (`package install`, or a
`.tinypack` file), else the official pack.

## Packs repository

- Add `index-v1.toml`.
- `just index` rewrites its entries from the published release named by
  `python/VERSION`; it goes in through a pull request, like any change.
- The check workflow downloads each listed file and compares size and digest.

## Not doing

- Choosing or pinning a pack version from the command line.
- Revoking a pack.
- A `--pull` flag for packs.

## Costs

- Runs within 24 hours of a check read one local file.
- The run that checks adds one HTTPS request: 46–74 ms in five tries from one Mac
  on a fast connection, 203 ms on the first. This is not measured elsewhere.
- A run that finds a newer pack also downloads it, about 67 MB for Python.

## A silent network

The downloader waits 10 minutes on a server that says nothing, which is wrong for a
check that may be skipped. A list check with something to fall back on, including
name lookup and connecting, gives up after 2 seconds in all.

## Left to the builder

How the URL, its key and its entry are stored, provided that a `tinymachine`
older than this still reads `owner-build.toml`, and that a URL pack and a named
pack with the same name can both be installed.
