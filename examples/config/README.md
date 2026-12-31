# Example configs

| File | Used by |
| --- | --- |
| [owner-build.toml](owner-build.toml) | `build`, `run <folder>`, `package seal` |
| [run.toml](run.toml) | `run --config` |
| [installed.toml](installed.toml) | `run` without `--config` |
| [app-trust.toml](app-trust.toml) | the trust snapshot the two above name |

Angle-bracket values are yours to fill in. The [operator
guide](../../docs/operators.md) says what each pin and trust file does.

A file built on this machine runs without the last three. To run a machine from a source
checkout without writing any of these, use `just run`.
