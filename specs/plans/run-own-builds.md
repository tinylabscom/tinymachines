# Run your own builds without a configuration

Status: proposed, not implemented.

## Goal

```sh
tinymachine build ./checker
tinymachine machine run checker.tinymachine
```

A file you built on this machine runs without a configuration. Anyone else's
file is refused until you trust it, as now. `run <folder>` already works this
way; a built file should too, and it starts without rebuilding.

## Today

- `run <folder>` signs with this machine's app key, enrolls that key as a local
  publisher, and writes the launch policy itself.
- `build` signs with `app_signing_key` from `owner-build.toml`. For a
  `just builder` setup that is `builder/app.der`, a different key.
- `run <file>` needs `--config` or `installed.toml`, each pinning one exact
  application digest.

## Change

1. **`build` signs with this machine's app key** when `owner-build.toml` names no
   `app_signing_key`, and enrolls it as `run <folder>` does. `just builder` stops
   writing that line. An operator's configuration that names a key is unchanged.
2. **`run <file>` falls back to this machine's trust** when there is no
   `--config` and no `installed.toml`. The launch policy is the one a folder run
   uses: the local app publisher, the base trust from `owner-build.toml`, 1 vCPU,
   the memory the file asks for, and the usual evidence store.

`--config` and `installed.toml` keep their meaning and take priority. Either one
replaces the local trust entirely; nothing is merged, and a file one of them
refuses is not retried under local trust. `warm`, `--require-warm` and
`--detach` take the same path, so they follow.

## Still refused

- A file signed by any other key, including one built on another machine.
- A changed file, an untrusted or revoked base, or an older signing generation.
- Anything on a machine that has never built: there is no local trust to use,
  and `run` does not create it for a file.

## What gets weaker

- **Old builds run.** Every file this key has signed is accepted, including one
  with a bug since fixed. Use `--config` to pin one build.
- **The key is the boundary.** Whoever can read this machine's app key can make
  files that run here. That is already true of `run <folder>`.
- **The file sets its own memory.** As with a folder, there is no separate
  ceiling.

## Open questions

- Without `owner-build.toml` there is no base trust, so a file copied to a fresh
  machine is refused even if the same key signed it. Proposed: accept that.
- Should the run say which policy it used? Proposed: one line on stderr,
  `trust: this machine's own signer`, and the receipt records that policy's
  digest as it does for a folder.

## Done when

Scenarios, on HVF and Firecracker:

- A built file runs with no configuration.
- Refused: another signer's file; a changed file; an untrusted base; no local
  trust; an `installed.toml` that names a different application.

The README drops the `run.toml` steps from the artifact checker example.
