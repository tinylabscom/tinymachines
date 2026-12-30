# Signed pack version

Implemented in TinyMachines; the packs repository still has to pass it. Part of [Slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice).

## Why

Fetching `publisher/pack/version` needs the version signed, so that a source
cannot serve one version as another. Requiring it is cheap now; after outside
publishers exist, it would break their packs.

## Goals and limits

The signed manifest gains a version, required of every pack, software disk or
rootfs.

Not part of this change: fetching, comparing or upgrading versions; a list of
components and licenses (below); and what a pack needs from the base or at run
time. Those fields arrive with the code that enforces them, as optional fields,
which leaves existing packs valid. An older `tinymachine` refuses a pack that
uses one.

## The manifest

```toml
pack_version = "3.14.11-r2"   # `version` is already the manifest format
```

`pack_version` is 1 to 64 of `a-z 0-9 . _ -`, starting with a letter or digit.
Versions are compared only for equality. The rule sits with the other
declarations in `crates/tm-package/src/pack.rs`, so sealing, verifying and
unverified claims share it.

A pack without the field is refused with the message an older pack gets today:
"this pack was sealed by an older tinymachine; seal it again". There is no
compatibility path.

## Commands

`package seal-pack` takes a required `--pack-version VERSION`. The version is
printed by `seal-pack` and `package install`, and in the question that asks
about a new publisher.

Installing stays keyed by pack name: another version of an installed name is
still refused until the operator removes the entry.

## Approaches

| Question | Choice | Not chosen |
| --- | --- | --- |
| Version | Opaque string, equality only. The source says which is newest | Semantic versions: they need ordering rules nothing uses, and upstream versions do not all fit |
| Components and licenses | Left out. Nothing would read or check the list, and the disk carries its license texts | A required list: publishers write it by hand and it can be wrong. It cannot be made required later; the owner accepted that on 2026-12-29 |
| Run-time needs | Added when enforced | Declared now: nothing would check them, and their shape is likely to change |

## Order

1. TinyMachines: manifest, `seal-pack`, messages, fixtures, docs, and a passing
   and a refusing scenario for the new option.
2. `tinymachines-packs`: pass `--pack-version` from `python/VERSION` in
   `release.sh`, and move `tinymachines.rev` to the merged change.
3. The owner signs `python/3.14.11-r2`, once.
