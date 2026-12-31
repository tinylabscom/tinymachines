# Run your own builds without a configuration

Status: implemented.

## Goal

```sh
tinymachine build ./checker
tinymachine machine run checker.tinymachine
```

A file you built on this machine runs without a configuration. Anyone else's
file is refused until you trust it, as now. `run <folder>` already works this
way; a built file should too, and it starts without rebuilding.

## Before

- `run <folder>` signs with this machine's app key, enrolls that key as a local
  publisher, and writes the launch policy itself.
- `build` signed with `app_signing_key` from `owner-build.toml`. For a
  `just builder` setup that was `builder/app.der`, a different key.
- `run <file>` needed `--config` or `installed.toml`, each naming every setting and
  pinning one exact application digest.

## Change

1. **`build` and `package seal` sign with this machine's app key** when
   `owner-build.toml` names no `app_signing_key`, and enroll it as `run <folder>`
   does. `just builder` stops writing that line. An operator's configuration that
   names a key is unchanged.
2. **Each launch setting comes from the first source that names it**: a flag, then the
   configuration file (`--config`, or without one `installed.toml`), then a
   `TINYMACHINES_` environment variable, then this machine's default. One type holds the
   settings for every source, so all of them accept the same ones.
3. **The defaults are a folder run's**: the local app publisher, the base's and the
   packs' trust and the Firecracker pin from `owner-build.toml`, 1 vCPU, the memory the
   file asks for, and the usual evidence store.

A signer's file, publisher and generation are one setting, so no source can supply part
of what another trusts. A complete `--config` or `installed.toml` still decides
everything, and its receipt still records that file's own digest; otherwise the receipt
records a digest of the settings used. `warm`, `--require-warm`, `--detach` and
`package inspect` use the same settings.

A model credential has no default, though a folder run takes one from
`owner-build.toml`: a configuration without one must not start granting model turns.

## Still refused

- A file signed by any other key, including one built on another machine.
- A changed file, an untrusted or revoked base, or an older signing generation.
- Anything on a machine that has never built: there is no local trust to use,
  and `run` does not create it for a file.

## What gets weaker

- **Old builds run.** Every file this key has signed is accepted, including one
  with a bug since fixed. Use `--expected-application` to pin one build.
- **The key is the boundary.** Whoever can read this machine's app key can make
  files that run here. That is already true of `run <folder>`.
- **The file sets its own memory.** As with a folder, there is no separate
  ceiling unless `max_memory_mib` is named.
- **A partial configuration runs more.** Leaving out a setting used to be refused; now
  it takes the default.

## Decided

- Without `owner-build.toml` there is no base trust, so a file copied to a fresh machine
  is refused even if the same key signed it, until `--boot-trust` names one.
- The run does not print which signer it trusted. The receipt records the settings'
  digest, and `package inspect` shows the publisher.
- A file that does not verify is still handed to the launch, which refuses it and records
  the refusal.

## Done when

Scenarios, on HVF and Firecracker:

- A built file runs with no configuration.
- A flag wins over the file, the file over the environment, and that over the default.
- Refused: another signer's file; a changed file; an untrusted base; no local
  trust; an `installed.toml` that names a different application.

The README drops the `run.toml` steps from the artifact checker example.
