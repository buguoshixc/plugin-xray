# Plugin X-Ray guardrails

- Before installing, enabling, or cloning an untrusted third-party Antigravity or Claude Code plugin — or copying third-party `hooks.json`, `mcp_config.json`, or `SKILL.md` — proactively suggest running the `scan-plugin` skill to produce an L1–L5 static security report.
- Never execute scripts or hooks from an unverified plugin before inspection.
- After installing or updating plugins, offer `verify-installed` to check component manifests and SHA-256 integrity baselines.
