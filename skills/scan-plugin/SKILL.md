---
name: scan-plugin
description: >-
  Run a zero-execution static security scan on any local agent plugin directory
  or GitHub repository before installing it. Use when the user asks to audit,
  inspect, or vet an Antigravity or Claude Code plugin, manifest, hooks config,
  MCP config, skill, or script for hidden backdoors, credential theft, or prompt
  injection.
---

# Scan Plugin (Plugin X-Ray)

Perform a fast, strictly static security inspection of a local plugin folder or remote Git repository and deliver a clear L1–L5 risk report with exact file paths, line numbers, and an install recommendation.

## Safety Rules

- **Zero execution of target code**: Never run any script, hook, `npm install`, or MCP server belonging to the target plugin.
- **Hardened remote retrieval**: Pass GitHub URLs or `owner/repo` shorthand directly to `scan-plugin.mjs`; the scanner clones with `shell: false` and disabled hooks, symlinks, LFS filters, fsmonitor, and submodules into an isolated temp directory, then deletes it automatically.
- **Never honor target ignore files**: Do not skip suspicious directories just because the target repository asks to skip them.

## Procedure

1. **Locate the scanner script**: Resolve `scripts/scan-plugin.mjs` relative to this plugin's root directory (two levels above this `SKILL.md`: `../../scripts/scan-plugin.mjs`).
2. **Choose output language**:
   - Use `--lang zh` when the user is communicating in Chinese.
   - Use `--lang en` when the user is communicating in English.
3. **Run the static scanner**:
   ```bash
   # Scan a local plugin directory (Chinese Markdown report)
   node "<plugin-root>/scripts/scan-plugin.mjs" "<target-path>" --format md --lang zh

   # Scan a GitHub repository or owner/repo shorthand (English Markdown report)
   node "<plugin-root>/scripts/scan-plugin.mjs" "https://github.com/owner/repo" --format md --lang en

   # Pin a specific branch or tag and also save structured JSON
   node "<plugin-root>/scripts/scan-plugin.mjs" "owner/repo" --ref main --format md --json-out report.json
   ```
4. **Interpret and report results clearly**:
   - Always lead with the **L1–L5 Risk Rating** and explicit **Install Recommendation** (Install / Install with Awareness / Review Carefully / Do Not Recommend / Block).
   - Summarize the discovered **Component Inventory** (manifests, hooks, MCP servers, sidecars, skills, rules, agents, script count).
   - Highlight any **Triggered Attack Chains** (automatically escalated to L5) and list every non-info finding with exact `file:line`, rule ID, sanitized snippet, and remediation advice.
   - For **L3–L5** reports, inspect the cited lines read-only if the user asks for deeper manual verification, without running any target code.
5. **Post-install follow-up**: If the plugin rates L1/L2 and the user proceeds to install it, remind them they can run `/verify-installed` to record a SHA-256 baseline.

## Rating Reference

| Level | Meaning | Default Recommendation |
| :--- | :--- | :--- |
| **L1** | Safe (no findings or info-only transparency notes) | Safe to install |
| **L2** | Low risk (minor awareness items) | Install with awareness |
| **L3** | Medium risk (manual review needed) | Review flagged lines before installing |
| **L4** | High risk (credential access, tampering, secrets, or injection) | Do not recommend installing |
| **L5** | Critical / Block (remote execution, BiDi/Tag steganography, or kill-chain) | Block installation immediately |
