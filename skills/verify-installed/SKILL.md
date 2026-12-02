---
name: verify-installed
description: >-
  Audit already-installed Antigravity and Claude Code plugins on disk to verify
  component inventories, detect undeclared or path-escaping hooks and MCP
  servers, compute SHA-256 baselines, and catch silent post-install tampering.
  Use when the user asks to check installed plugins, save integrity baselines,
  or verify whether installed components were modified.
---

# Verify Installed Plugins (Plugin X-Ray Probe)

Inspect installed plugin directories across Antigravity (`~/.gemini/config/plugins`, workspace `.agents/plugins`) and Claude Code (`~/.claude/plugins`), verify component transparency, and detect unauthorized post-install file drift via SHA-256 digests.

## Procedure

1. **Locate the probe script**: Resolve `scripts/verify-installed.mjs` two levels above this `SKILL.md` (`../../scripts/verify-installed.mjs`).
2. **Choose the appropriate verification mode**:

   - **Mode 1 — Instant Component & Anomaly Audit (default)**
     Discovers all installed plugins, computes deterministic SHA-256 tree digests, and flags hidden dotfile scripts, escaping symlinks, path-escaping hooks, duplicate MCP configs, and active hooks or MCP servers omitted from manifest/README declarations:
     ```bash
     node "<plugin-root>/scripts/verify-installed.mjs" --lang zh
     ```

   - **Mode 2 — SHA-256 Integrity Baseline Save & Drift Verification**
     Record a trusted baseline snapshot right after auditing/installing plugins, then verify later to detect any `ADDED`, `MODIFIED`, or `REMOVED` files:
     ```bash
     # Save baseline snapshot (defaults to ~/.plugin-xray/baselines.json)
     node "<plugin-root>/scripts/verify-installed.mjs" --save-baseline --lang zh

     # Verify current disk state against saved baseline
     node "<plugin-root>/scripts/verify-installed.mjs" --verify --lang zh
     ```

   - **Mode 3 — Direct Source Comparison (`--against`)**
     Compare a specific installed plugin on disk directly against its upstream Git repository or local source folder to rule out supply-chain substitution or post-install patching:
     ```bash
     node "<plugin-root>/scripts/verify-installed.mjs" --name "<plugin-name>" --against "<source-dir-or-github-url>" --lang zh
     ```

3. **Useful filtering flags**:
   - `--plugin-dir <path>`: Audit a specific plugin directory or custom plugins folder.
   - `--workspace <path>`: Include workspace-scoped `.agents/plugins` discovery.
   - `--format json`: Emit machine-readable JSON with full per-file SHA-256 maps.
   - `--fail-on-drift`: Exit with code `2` if drift or structural anomalies are found (useful for automation).
4. **Report clearly**:
   - Present the installed plugin inventory table (platform, hooks count, MCP count, skills count, tree SHA-256, anomalies).
   - Call out any structural anomalies or `ADDED` / `MODIFIED` / `REMOVED` files immediately, and suggest running `/scan-plugin` on any drifted plugin directory to inspect the changed lines.
