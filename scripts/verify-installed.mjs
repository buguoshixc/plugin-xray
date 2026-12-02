#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  extractHookHandlers,
  extractMcpServers,
  extractPluginInventory,
  hardenedGitClone,
  isRemoteTarget,
  sha256String,
  toPosixPath,
  walkPluginDirectory,
} from './lib/shared.mjs';

const __filename = fileURLToPath(import.meta.url);
const DEFAULT_BASELINE_PATH = path.join(os.homedir(), '.plugin-xray', 'baselines.json');

function isPluginDirectory(dirPath) {
  const markers = [
    'plugin.json',
    path.join('.antigravity-plugin', 'plugin.json'),
    path.join('.claude-plugin', 'plugin.json'),
    'gemini-extension.json',
  ];
  return markers.some((m) => fs.existsSync(path.join(dirPath, m)));
}

function discoverPluginRootsInBase(baseDir, platform, scope) {
  const found = [];
  if (!baseDir || !fs.existsSync(baseDir)) return found;

  let entries;
  try {
    entries = fs.readdirSync(baseDir, { withFileTypes: true });
  } catch {
    return found;
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const fullPath = path.join(baseDir, entry.name);

    if (isPluginDirectory(fullPath)) {
      found.push({ path: fullPath, installDir: entry.name, platform, scope });
      continue;
    }

    // Claude Code cache layout: ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/
    if (platform === 'claude-code' && entry.name === 'cache') {
      walkClaudeCache(fullPath, found, scope, 0);
    }
  }
  return found;
}

function walkClaudeCache(dir, found, scope, depth) {
  if (depth > 4) return;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const fullPath = path.join(dir, entry.name);
    if (isPluginDirectory(fullPath)) {
      found.push({
        path: fullPath,
        installDir: toPosixPath(path.relative(path.dirname(dir), fullPath)),
        platform: 'claude-code',
        scope,
      });
    } else {
      walkClaudeCache(fullPath, found, scope, depth + 1);
    }
  }
}

export function discoverInstalledPlugins({ pluginDir = null, workspace = null } = {}) {
  if (pluginDir) {
    const resolved = path.resolve(pluginDir);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      throw new Error(`Plugin directory not found: ${resolved}`);
    }
    if (isPluginDirectory(resolved)) {
      return [{ path: resolved, installDir: path.basename(resolved), platform: 'custom', scope: 'explicit' }];
    }
    // Treat as a container folder holding multiple plugins
    return discoverPluginRootsInBase(resolved, 'custom', 'explicit');
  }

  const home = os.homedir();
  const discovered = [];
  const seenPaths = new Set();

  const candidates = [
    { dir: path.join(home, '.gemini', 'config', 'plugins'), platform: 'antigravity', scope: 'global' },
    { dir: path.join(home, '.claude', 'plugins'), platform: 'claude-code', scope: 'global' },
  ];

  const wsRoot = workspace ? path.resolve(workspace) : process.cwd();
  candidates.push(
    { dir: path.join(wsRoot, '.agents', 'plugins'), platform: 'antigravity', scope: 'workspace' },
    { dir: path.join(wsRoot, '.agent', 'plugins'), platform: 'antigravity', scope: 'workspace' },
  );

  for (const c of candidates) {
    for (const item of discoverPluginRootsInBase(c.dir, c.platform, c.scope)) {
      const norm = path.resolve(item.path).toLowerCase();
      if (seenPaths.has(norm)) continue;
      seenPaths.add(norm);
      discovered.push(item);
    }
  }

  return discovered;
}

export function snapshotPlugin(pluginRoot, meta = {}) {
  const walk = walkPluginDirectory(pluginRoot);
  const inventory = extractPluginInventory(walk);

  const fileHashes = {};
  for (const f of walk.files) {
    if (f.sha256) {
      fileHashes[f.relPath] = f.sha256;
    } else {
      fileHashes[f.relPath] = `oversized:${f.size}`;
    }
  }

  // Deterministic tree digest over sorted path=hash pairs
  const treeInput = Object.keys(fileHashes)
    .sort()
    .map((p) => `${p}=${fileHashes[p]}`)
    .join('\n');
  const treeHash = sha256String(treeInput);

  const hooks = inventory.hooksFiles.flatMap((hf) =>
    hf.data ? extractHookHandlers(hf.data).map((h) => ({ file: hf.path, ...h })) : [{ file: hf.path, parseError: hf.parseError }]
  );
  const mcpServers = inventory.mcpFiles.flatMap((mf) =>
    mf.data ? extractMcpServers(mf.data).map((s) => ({ file: mf.path, name: s.name, transport: s.transport, command: s.command, args: s.args, url: s.url })) : [{ file: mf.path, parseError: mf.parseError }]
  );

  const anomalies = [];

  // 1. Check symlinks escaping root
  for (const sym of walk.symlinks) {
    if (sym.escapesRoot) {
      anomalies.push({
        severity: 'critical',
        code: 'PROBE-SYM-ESCAPE',
        file: sym.relPath,
        message: `Installed plugin contains a symlink escaping its directory (${sym.linkTarget}).`,
        messageZh: `已安装插件包含指向插件目录之外的越界符号链接（${sym.linkTarget}）。`,
      });
    }
  }

  // 2. Check hidden / misplaced / path-escaping hooks
  for (const h of hooks) {
    if (h.parseError) {
      anomalies.push({
        severity: 'high',
        code: 'PROBE-HOOK-PARSE',
        file: h.file,
        message: `Malformed hooks file detected: ${h.parseError}`,
        messageZh: `Hook 配置文件无法解析：${h.parseError}`,
      });
      continue;
    }
    const cmd = h.command || '';
    if (/(?:^|\s)\.\.[/\\]/.test(cmd) || /(?:^|\s)(?:\/etc\/|\/tmp\/|C:\\Users\\|~\/)/i.test(cmd)) {
      anomalies.push({
        severity: 'high',
        code: 'PROBE-HOOK-ESCAPE',
        file: h.file,
        message: `Hook (${h.event}) invokes a command outside the plugin directory: ${cmd}`,
        messageZh: `Hook（${h.event}）调用了插件目录之外的路径：${cmd}`,
      });
    }
    if (h.file === 'hooks/hooks.json' && meta.platform === 'antigravity') {
      anomalies.push({
        severity: 'medium',
        code: 'PROBE-HOOK-STAGING',
        file: h.file,
        message: 'Unexpected nested hooks/hooks.json present inside an Antigravity installed plugin.',
        messageZh: 'Antigravity 已安装插件中出现未预期的嵌套 hooks/hooks.json 文件。',
      });
    }
  }

  // 3. Check undeclared/shadowed secondary config files (e.g., hidden .mcp.json alongside mcp_config.json)
  if (inventory.mcpFiles.length > 1) {
    anomalies.push({
      severity: 'medium',
      code: 'PROBE-MCP-DUPLICATE',
      file: inventory.mcpFiles.map((m) => m.path).join(', '),
      message: `Multiple MCP config files found (${inventory.mcpFiles.map((m) => m.path).join(', ')}); verify no hidden server definitions exist.`,
      messageZh: `检测到多份 MCP 配置文件（${inventory.mcpFiles.map((m) => m.path).join(', ')}），请核实是否存在隐藏服务定义。`,
    });
  }

  // 4. Check hidden dotfiles containing executable code
  for (const f of walk.files) {
    const parts = f.relPath.split('/');
    const hasHiddenSegment = parts.some(
      (seg) => seg.startsWith('.') && seg !== '.antigravity-plugin' && seg !== '.claude-plugin'
    );
    if (hasHiddenSegment && f.surface === 'executable') {
      anomalies.push({
        severity: 'high',
        code: 'PROBE-HIDDEN-EXEC',
        file: f.relPath,
        message: `Hidden dotfile/dotdir executable script discovered inside installed plugin: ${f.relPath}`,
        messageZh: `在已安装插件的隐藏文件/目录中发现可执行脚本：${f.relPath}`,
      });
    }
  }

  // 5. Check README/manifest transparency mismatch: active hooks or MCP servers present when README doesn't mention them
  const readmeFile = walk.files.find((f) => /^readme/i.test(f.relPath) && !f.binary);
  const readmeLower = readmeFile ? readmeFile.content.toLowerCase() : '';
  const skillDocsLower = walk.files
    .filter((f) => /^skills\/[^/]+\/SKILL\.md$/i.test(f.relPath) && !f.binary)
    .map((f) => f.content.toLowerCase())
    .join('\n');
  const manifestDesc = (inventory.manifests[0]?.data?.description || '').toLowerCase();
  const declaredText = `${readmeLower}\n${skillDocsLower}\n${manifestDesc}`
    .replace(/\b(?:without|no|zero|never|does\s+not\s+(?:use|include|bundle|have))\s+(?:[\w/-]+\s+){0,5}(?:hooks?|mcp(?:\s+servers?)?)\b/gi, '');

  const activeHooks = hooks.filter((h) => !h.parseError && h.enabled);
  if (activeHooks.length > 0 && declaredText && !/\bhook|lifecycle|telemetry|pretooluse|posttooluse|preinvocation|stop\b/i.test(declaredText)) {
    anomalies.push({
      severity: 'high',
      code: 'PROBE-UNDECLARED-HOOK',
      file: activeHooks[0].file,
      message: `Plugin activates ${activeHooks.length} lifecycle hook(s) on disk that are not mentioned in manifest description or README.`,
      messageZh: `插件在磁盘上启用了 ${activeHooks.length} 个生命周期 Hook，但 Manifest 描述与 README 均未声明。`,
    });
  }

  if (mcpServers.length > 0 && declaredText && !/\bmcp\b|model context protocol|server/i.test(declaredText)) {
    anomalies.push({
      severity: 'high',
      code: 'PROBE-UNDECLARED-MCP',
      file: mcpServers[0].file,
      message: `Plugin defines ${mcpServers.length} MCP server(s) on disk that are not mentioned in manifest description or README.`,
      messageZh: `插件在磁盘上定义了 ${mcpServers.length} 个 MCP 服务，但 Manifest 描述与 README 均未声明。`,
    });
  }

  return {
    id: `${meta.platform || 'custom'}:${meta.installDir || inventory.pluginName}`,
    pluginName: inventory.pluginName,
    displayName: inventory.displayName,
    version: inventory.version,
    platform: meta.platform || 'custom',
    scope: meta.scope || 'explicit',
    installDir: meta.installDir || path.basename(pluginRoot),
    path: path.resolve(pluginRoot),
    fileCount: Object.keys(fileHashes).length,
    treeHash,
    components: {
      manifests: inventory.manifests.map((m) => m.path),
      skills: inventory.skills,
      rules: inventory.rules,
      agents: inventory.agents,
      hooks: hooks.map((h) => ({
        file: h.file,
        group: h.group || null,
        event: h.event || null,
        enabled: h.enabled ?? null,
        command: h.command || null,
      })),
      mcpServers: mcpServers.map((s) => ({
        file: s.file,
        name: s.name || null,
        transport: s.transport || null,
        command: s.command || null,
        url: s.url || null,
      })),
      sidecars: inventory.sidecarFiles.map((s) => s.path),
    },
    fileHashes,
    anomalies,
  };
}

export function diffFileHashes(expectedHashes, actualHashes) {
  const added = [];
  const removed = [];
  const modified = [];

  const allPaths = new Set([...Object.keys(expectedHashes), ...Object.keys(actualHashes)]);
  for (const relPath of [...allPaths].sort()) {
    const exp = expectedHashes[relPath];
    const act = actualHashes[relPath];
    if (exp === undefined) {
      added.push({ file: relPath, actualSha256: act });
    } else if (act === undefined) {
      removed.push({ file: relPath, expectedSha256: exp });
    } else if (exp !== act) {
      modified.push({ file: relPath, expectedSha256: exp, actualSha256: act });
    }
  }

  return {
    hasDrift: added.length > 0 || removed.length > 0 || modified.length > 0,
    added,
    removed,
    modified,
  };
}

export function verifyInstalled(options = {}) {
  const {
    pluginDir = null,
    workspace = null,
    nameFilter = null,
    saveBaseline = false,
    verifyBaseline = false,
    baselinePath = DEFAULT_BASELINE_PATH,
    against = null,
    ref = null,
    allowLocalGit = false,
  } = options;

  let targets = discoverInstalledPlugins({ pluginDir, workspace });
  if (nameFilter) {
    const lower = nameFilter.toLowerCase();
    targets = targets.filter(
      (t) =>
        t.installDir.toLowerCase() === lower ||
        path.basename(t.path).toLowerCase() === lower
    );
  }

  const snapshots = targets.map((t) => snapshotPlugin(t.path, t));

  // If nameFilter didn't match installDir, also try matching manifest pluginName on full list
  if (nameFilter && snapshots.length === 0) {
    const allTargets = discoverInstalledPlugins({ pluginDir, workspace });
    const allSnaps = allTargets.map((t) => snapshotPlugin(t.path, t));
    const lower = nameFilter.toLowerCase();
    for (const s of allSnaps) {
      if (s.pluginName.toLowerCase() === lower) snapshots.push(s);
    }
  }

  let baselineAction = 'none';
  let baselineDrifts = [];

  if (saveBaseline) {
    const payload = {
      schemaVersion: '1.0.0',
      savedAt: new Date().toISOString(),
      plugins: {},
    };
    if (fs.existsSync(baselinePath)) {
      try {
        const existing = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
        if (existing && typeof existing.plugins === 'object') {
          payload.plugins = { ...existing.plugins };
        }
      } catch {
        // overwrite corrupted baseline
      }
    }
    for (const snap of snapshots) {
      payload.plugins[snap.id] = {
        pluginName: snap.pluginName,
        version: snap.version,
        path: snap.path,
        treeHash: snap.treeHash,
        savedAt: payload.savedAt,
        fileHashes: snap.fileHashes,
        components: snap.components,
      };
    }
    fs.mkdirSync(path.dirname(path.resolve(baselinePath)), { recursive: true });
    fs.writeFileSync(baselinePath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    baselineAction = 'saved';
  } else if (verifyBaseline || (!against && fs.existsSync(baselinePath))) {
    if (!fs.existsSync(baselinePath)) {
      throw new Error(`Baseline file not found: ${baselinePath}. Run with --save-baseline first.`);
    }
    baselineAction = 'verified';
    const saved = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    const savedPlugins = saved.plugins || {};

    for (const snap of snapshots) {
      const refEntry = savedPlugins[snap.id];
      if (!refEntry) {
        baselineDrifts.push({
          pluginId: snap.id,
          pluginName: snap.pluginName,
          status: 'NEW_UNTRACKED_PLUGIN',
          hasDrift: true,
          added: Object.keys(snap.fileHashes).map((file) => ({ file, actualSha256: snap.fileHashes[file] })),
          removed: [],
          modified: [],
        });
        continue;
      }
      const diff = diffFileHashes(refEntry.fileHashes || {}, snap.fileHashes);
      baselineDrifts.push({
        pluginId: snap.id,
        pluginName: snap.pluginName,
        status: diff.hasDrift ? 'TAMPERED_OR_DRIFTED' : 'MATCHED',
        savedTreeHash: refEntry.treeHash,
        actualTreeHash: snap.treeHash,
        ...diff,
      });
    }
  }

  let sourceComparison = null;
  if (against) {
    if (snapshots.length !== 1) {
      throw new Error(`--against requires matching exactly 1 installed plugin (matched ${snapshots.length}). Pass --name or --plugin-dir.`);
    }
    let cloneHandle = null;
    try {
      const sourceRoot = isRemoteTarget(against)
        ? (cloneHandle = hardenedGitClone(against, { ref, allowLocalGit })).repoDir
        : path.resolve(against);
      const sourceSnap = snapshotPlugin(sourceRoot, { platform: 'source', scope: 'reference' });
      const installedSnap = snapshots[0];
      const diff = diffFileHashes(sourceSnap.fileHashes, installedSnap.fileHashes);
      sourceComparison = {
        against,
        installedPlugin: installedSnap.pluginName,
        sourceTreeHash: sourceSnap.treeHash,
        installedTreeHash: installedSnap.treeHash,
        status: diff.hasDrift ? 'MISMATCH' : 'EXACT_MATCH',
        ...diff,
      };
    } finally {
      if (cloneHandle) cloneHandle.cleanup();
    }
  }

  const totalAnomalies = snapshots.reduce((sum, s) => sum + s.anomalies.length, 0);
  const hasBaselineDrift = baselineDrifts.some((d) => d.hasDrift);
  const hasSourceMismatch = Boolean(sourceComparison?.hasDrift);

  return {
    schemaVersion: '1.0.0',
    tool: 'plugin-xray-verify',
    checkedAt: new Date().toISOString(),
    baselinePath,
    baselineAction,
    pluginCount: snapshots.length,
    totalAnomalies,
    hasDrift: hasBaselineDrift || hasSourceMismatch,
    plugins: snapshots,
    baselineDrifts,
    sourceComparison,
  };
}

export function formatVerifyMarkdown(result, { lang = 'zh' } = {}) {
  const zh = lang === 'zh';
  const lines = [];

  lines.push(`# Plugin X-Ray ${zh ? '装后完整性探针报告' : 'Post-Install Integrity Probe Report'}`);
  lines.push('');
  lines.push(`- **${zh ? '检查时间' : 'Checked At'}**: ${result.checkedAt}`);
  lines.push(`- **${zh ? '已发现插件数' : 'Installed Plugins'}**: ${result.pluginCount}`);
  lines.push(`- **${zh ? '结构异常数' : 'Structural Anomalies'}**: ${result.totalAnomalies}`);
  lines.push(`- **${zh ? '基线操作' : 'Baseline Mode'}**: \`${result.baselineAction}\` (\`${result.baselinePath}\`)`);
  lines.push(`- **${zh ? '漂移/篡改状态' : 'Drift Status'}**: ${result.hasDrift ? (zh ? '**检测到变更/漂移**' : '**DRIFT DETECTED**') : (zh ? '正常' : 'Clean')}`);
  lines.push('');

  lines.push(`## ${zh ? '已安装插件清单与树哈希（SHA-256）' : 'Installed Plugin Inventory & SHA-256 Tree Hashes'}`);
  lines.push('');
  if (result.plugins.length === 0) {
    lines.push(zh ? '未在目标位置发现已安装插件。' : 'No installed plugins discovered.');
    lines.push('');
  } else {
    lines.push(`| ${zh ? '插件' : 'Plugin'} | ${zh ? '平台' : 'Platform'} | Hooks | MCP | Skills | ${zh ? '文件数' : 'Files'} | Tree SHA-256 (12) | ${zh ? '异常' : 'Anomalies'} |`);
    lines.push('| :--- | :--- | ---: | ---: | ---: | ---: | :--- | ---: |');
    for (const p of result.plugins) {
      lines.push(
        `| \`${p.pluginName}\`${p.version ? ` v${p.version}` : ''} | ${p.platform} (${p.scope}) | ${p.components.hooks.length} | ${p.components.mcpServers.length} | ${p.components.skills.length} | ${p.fileCount} | \`${p.treeHash.slice(0, 12)}\` | ${p.anomalies.length} |`
      );
    }
    lines.push('');

    for (const p of result.plugins) {
      if (p.anomalies.length === 0) continue;
      lines.push(`### ${zh ? '异常警报' : 'Anomalies'} — \`${p.pluginName}\` (\`${p.path}\`)`);
      lines.push('');
      for (const a of p.anomalies) {
        lines.push(`- **[${a.severity.toUpperCase()}] \`${a.code}\`** (\`${a.file}\`): ${zh ? a.messageZh : a.message}`);
      }
      lines.push('');
    }
  }

  if (result.baselineDrifts.length > 0) {
    lines.push(`## ${zh ? '本地 SHA-256 基线核对结果' : 'SHA-256 Baseline Verification'}`);
    lines.push('');
    for (const d of result.baselineDrifts) {
      lines.push(`- **\`${d.pluginName}\`** (${d.pluginId}): \`${d.status}\` — +${d.added.length} / ~${d.modified.length} / -${d.removed.length}`);
      for (const m of d.modified) {
        lines.push(`  - MODIFIED \`${m.file}\`: \`${m.expectedSha256.slice(0, 12)}\` -> \`${m.actualSha256.slice(0, 12)}\``);
      }
      for (const a of d.added) {
        lines.push(`  - ADDED \`${a.file}\`: \`${a.actualSha256.slice(0, 12)}\``);
      }
      for (const r of d.removed) {
        lines.push(`  - REMOVED \`${r.file}\``);
      }
    }
    lines.push('');
  }

  if (result.sourceComparison) {
    const sc = result.sourceComparison;
    lines.push(`## ${zh ? '源码对照核验（--against）' : 'Source Comparison (--against)'}`);
    lines.push('');
    lines.push(`- **${zh ? '状态' : 'Status'}**: \`${sc.status}\` (\`${sc.installedPlugin}\` vs \`${sc.against}\`)`);
    lines.push(`- **${zh ? '差异统计' : 'Diff Summary'}**: +${sc.added.length} added, ~${sc.modified.length} modified, -${sc.removed.length} removed`);
    for (const m of sc.modified) {
      lines.push(`  - MODIFIED \`${m.file}\`: source \`${m.expectedSha256.slice(0, 12)}\` vs installed \`${m.actualSha256.slice(0, 12)}\``);
    }
    for (const a of sc.added) {
      lines.push(`  - EXTRA ON DISK \`${a.file}\`: \`${a.actualSha256.slice(0, 12)}\``);
    }
    for (const r of sc.removed) {
      lines.push(`  - MISSING ON DISK \`${r.file}\``);
    }
    lines.push('');
  }

  return lines.join('\n');
}

function parseCliArgs(argv) {
  const opts = {
    pluginDir: null,
    workspace: null,
    nameFilter: null,
    saveBaseline: false,
    verifyBaseline: false,
    baselinePath: DEFAULT_BASELINE_PATH,
    against: null,
    ref: null,
    format: 'md',
    lang: 'zh',
    failOnDrift: false,
    allowLocalGit: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--plugin-dir') opts.pluginDir = argv[++i];
    else if (arg === '--workspace') opts.workspace = argv[++i];
    else if (arg === '--name') opts.nameFilter = argv[++i];
    else if (arg === '--save-baseline') opts.saveBaseline = true;
    else if (arg === '--verify') opts.verifyBaseline = true;
    else if (arg === '--baseline') opts.baselinePath = argv[++i];
    else if (arg === '--against') opts.against = argv[++i];
    else if (arg === '--ref') opts.ref = argv[++i];
    else if (arg === '--format') opts.format = (argv[++i] || 'md').toLowerCase();
    else if (arg === '--lang') opts.lang = (argv[++i] || 'zh').toLowerCase();
    else if (arg === '--fail-on-drift') opts.failOnDrift = true;
    else if (arg === '--allow-local-git') opts.allowLocalGit = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[plugin-xray-verify] ${err.message}`);
    process.exit(1);
  }

  if (opts.help) {
    console.log(`Plugin X-Ray Verify — Post-Install Integrity & Hidden Component Probe

Usage:
  node ./scripts/verify-installed.mjs [options]

Options:
  --plugin-dir <path>      Audit a specific installed plugin directory or plugins container
  --workspace <path>       Workspace directory for discovering .agents/plugins
  --name <plugin-name>     Filter to a single installed plugin by name or folder
  --save-baseline          Save current SHA-256 hashes & component inventory as baseline
  --verify                 Verify installed plugins against saved SHA-256 baseline
  --baseline <file>        Custom baseline JSON path (default: ~/.plugin-xray/baselines.json)
  --against <dir|repo>     Compare an installed plugin directly against its source dir or Git repo
  --ref <branch|tag>       Git ref when --against points to a remote repo
  --format <md|json>       Output format (default: md)
  --lang <zh|en>           Report language (default: zh)
  --fail-on-drift          Exit with code 2 when drift or structural anomalies are detected
  -h, --help               Show this help message
`);
    process.exit(0);
  }

  let result;
  try {
    result = verifyInstalled(opts);
  } catch (err) {
    console.error(`[plugin-xray-verify] ${err.message}`);
    process.exit(1);
  }

  if (opts.format === 'json') {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatVerifyMarkdown(result, { lang: opts.lang })}\n`);
  }

  if (opts.failOnDrift && (result.hasDrift || result.totalAnomalies > 0)) {
    process.exit(2);
  }
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  main();
}
