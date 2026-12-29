# Keep it small

Less code is always preferable when it preserves required behavior, security guarantees, and useful evidence. Start by asking what can be deleted, combined, or reused. Prefer removing an unnecessary path or abstraction to adding a wrapper around it.

- Keep one owner for each rule. Entry points may translate requests and results; they must not duplicate policy, validation, or lifecycle logic.
- Add code only for a current requirement. Do not scaffold unused interfaces, compatibility paths, configuration, or abstractions. Keep platform and privilege boundaries that serve a concrete purpose.
- Remove obsolete code and scaffolding when replacing them, after checking callers and supported workflows. Explain what disappeared and how the retained behavior was verified.
- Do not trade fail-closed behavior, meaningful tests, or audit evidence for fewer lines. Measure shipped code and dependencies separately from verification code; consolidate duplicate test setup without removing distinct witnesses.

## Pull requests and commits

Never add AI, agent, model, or tool attribution to pull requests or commits, in public or private repositories. This includes “Open in Delta” links, conversation or context links, names such as Claude, Kimi, or Codex used as credit, generated-by footers, and AI co-author trailers. Check PR titles, descriptions, and commit messages for attribution before publishing.
