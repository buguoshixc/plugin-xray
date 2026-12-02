import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

export const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

export const SEVERITY_TO_LEVEL = {
  none: 'L1',
  info: 'L1',
  low: 'L2',
  medium: 'L3',
  high: 'L4',
  critical: 'L5',
};

export const LEVEL_ORDER = ['L1', 'L2', 'L3', 'L4', 'L5'];

const CONFIG_BASENAMES = new Set([
  'plugin.json',
  'hooks.json',
  'mcp_config.json',
  '.mcp.json',
  'mcp.json',
  'sidecar.json',
  'package.json',
  'skills.json',
  'plugins.json',
  'gemini-extension.json',
  'marketplace.json',
]);

const EXECUTABLE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx',
  '.sh', '.bash', '.zsh', '.fish',
  '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs',
  '.py', '.pyw', '.rb', '.pl', '.php', '.lua', '.go', '.rs',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.tar', '.gz', '.tgz', '.7z', '.rar', '.xz', '.bz2',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.node', '.asar',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.mov', '.avi', '.mkv', '.webm',
  '.db', '.sqlite', '.sqlite3', '.pb',
]);

const MAX_SCAN_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB text scan cap

export function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

export function isRemoteTarget(target) {
  if (!target || typeof target !== 'string') return false;
  const trimmed = target.trim();
  if (/^(?:https?:\/\/|git@|ssh:\/\/)/i.test(trimmed)) return true;
  // GitHub owner/repo or owner/repo#ref or owner/repo@ref shorthand
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:[#@][A-Za-z0-9_./-]+)?$/.test(trimmed)) {
    // Only treat as remote shorthand if it does not exist locally
    return !fs.existsSync(path.resolve(trimmed));
  }
  return false;
}

export function normalizeRemoteTarget(target, explicitRef) {
  const trimmed = target.trim();
  let url = trimmed;
  let ref = explicitRef || null;

  const hashOrAt = trimmed.match(/^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(?:[#@]([A-Za-z0-9_./-]+))?$/);
  if (hashOrAt) {
    url = `https://github.com/${hashOrAt[1]}.git`;
    if (!ref && hashOrAt[2]) ref = hashOrAt[2];
    return { url, ref, displayTarget: trimmed };
  }

  // Handle https://github.com/owner/repo/tree/branch
  const ghTree = trimmed.match(/^(https:\/\/github\.com\/[^/]+\/[^/#?]+?)(?:\.git)?\/tree\/([^#?]+)$/i);
  if (ghTree) {
    url = `${ghTree[1]}.git`;
    if (!ref) ref = ghTree[2];
    return { url, ref, displayTarget: trimmed };
  }

  // Handle https://url#ref
  const urlHash = trimmed.match(/^((?:https?:\/\/|ssh:\/\/|git@)[^#]+)#(.+)$/i);
  if (urlHash) {
    url = urlHash[1];
    if (!ref) ref = urlHash[2];
  }

  return { url, ref, displayTarget: trimmed };
}

/**
 * Hardened static-only git clone:
 * - Uses spawnSync(..., { shell: false }) to eliminate shell injection
 * - Disables hooks, symlinks, fsmonitor, LFS smudge/process filters, submodules, and file:// protocol (unless allowLocalGit)
 */
export function hardenedGitClone(target, { ref = null, allowLocalGit = false } = {}) {
  const { url, ref: parsedRef, displayTarget } = normalizeRemoteTarget(target, ref);
  const resolvedRef = ref || parsedRef;

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-xray-clone-'));
  const emptyHooksDir = path.join(tempRoot, '_empty_hooks');
  const repoDir = path.join(tempRoot, 'repo');
  fs.mkdirSync(emptyHooksDir, { recursive: true });

  const args = [
    '-c', `core.hooksPath=${emptyHooksDir}`,
    '-c', 'core.symlinks=false',
    '-c', 'core.fsmonitor=false',
    '-c', 'core.autocrlf=false',
    '-c', 'filter.lfs.smudge=',
    '-c', 'filter.lfs.process=',
    '-c', 'filter.lfs.clean=',
    '-c', 'filter.lfs.required=false',
    '-c', 'credential.interactive=never',
  ];

  if (!allowLocalGit) {
    args.push('-c', 'protocol.file.allow=never');
  }

  args.push('clone', '--depth', '1', '--no-recurse-submodules');

  if (resolvedRef) {
    args.push('--branch', resolvedRef);
  }

  args.push('--', url, repoDir);

  const result = spawnSync('git', args, {
    shell: false,
    encoding: 'utf8',
    timeout: 60_000,
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: '0',
      GIT_LFS_SKIP_SMUDGE: '1',
    },
  });

  if (result.error || result.status !== 0) {
    cleanupTempDir(tempRoot);
    const errMsg = result.error ? result.error.message : (result.stderr || result.stdout || 'unknown git error').trim();
    throw new Error(`Hardened git clone failed for "${displayTarget}": ${errMsg}`);
  }

  return {
    tempRoot,
    repoDir,
    url,
    ref: resolvedRef,
    cleanup: () => cleanupTempDir(tempRoot),
  };
}

export function cleanupTempDir(dirPath) {
  if (!dirPath) return;
  try {
    fs.rmSync(dirPath, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup
  }
}

export function stripJsonCommentsAndTrailingCommas(text) {
  let out = '';
  let i = 0;
  let inString = false;
  let escape = false;

  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  // Remove trailing commas before } or ] outside strings
  let cleaned = '';
  inString = false;
  escape = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      cleaned += ch;
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') {
        continue;
      }
    }
    cleaned += ch;
  }

  return cleaned;
}

export function parseJsonc(text) {
  const withoutBom = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const cleaned = stripJsonCommentsAndTrailingCommas(withoutBom);
  return JSON.parse(cleaned);
}

/**
 * Find the 1-based line number of a string/key occurrence in raw text.
 */
export function findLineNumber(text, needle, startLine = 1) {
  if (!needle) return startLine;
  const lines = text.split(/\r?\n/);
  for (let i = Math.max(0, startLine - 1); i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return startLine;
}

export function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function sha256File(filePath) {
  return sha256Buffer(fs.readFileSync(filePath));
}

export function sha256String(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

export function globToRegExp(glob) {
  const normalized = toPosixPath(glob.trim());
  let regex = '^';
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*' && normalized[i + 1] === '*') {
      regex += '.*';
      i += 1;
      if (normalized[i + 1] === '/') i += 1;
    } else if (ch === '*') {
      regex += '[^/]*';
    } else if (ch === '?') {
      regex += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regex += `\\${ch}`;
    } else {
      regex += ch;
    }
  }
  regex += '$';
  return new RegExp(regex, 'i');
}

export function classifySurface(relPath, contentPreview = '') {
  const norm = toPosixPath(relPath);
  const lower = norm.toLowerCase();
  const base = path.posix.basename(lower);
  const ext = path.posix.extname(lower);

  if (
    CONFIG_BASENAMES.has(base) ||
    lower === '.antigravity-plugin/plugin.json' ||
    lower === '.claude-plugin/plugin.json' ||
    lower === 'hooks/hooks.json'
  ) {
    return 'config';
  }

  if (
    base === 'skill.md' ||
    /^rules\/.*\.md$/i.test(norm) ||
    /^agents\/.*\.md$/i.test(norm) ||
    /^commands\/.*\.md$/i.test(norm) ||
    base === 'agents.md' ||
    base === 'gemini.md' ||
    base === 'claude.md'
  ) {
    return 'instruction';
  }

  if (
    EXECUTABLE_EXTENSIONS.has(ext) ||
    /^#!/.test(contentPreview)
  ) {
    return 'executable';
  }

  if (
    /^readme/i.test(base) ||
    /^changelog/i.test(base) ||
    /^contributing/i.test(base) ||
    /^license/i.test(base) ||
    /^docs\//i.test(norm) ||
    /\/references\//i.test(norm) ||
    /\/examples\//i.test(norm) ||
    ext === '.md' ||
    ext === '.mdx' ||
    ext === '.txt'
  ) {
    return 'docs';
  }

  if (ext === '.json' || ext === '.yaml' || ext === '.yml' || ext === '.toml') {
    return 'config';
  }

  return 'other';
}

export function isProbablyBinary(filePath, buffer) {
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return true;
  const sampleLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

/**
 * Safely walk a plugin directory without following symlinks.
 * Records vendored node_modules, symlinks, binary/oversized files transparently.
 */
export function walkPluginDirectory(rootDir, { excludes = [] } = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const excludeRegexes = excludes.map(globToRegExp);
  const files = [];
  const symlinks = [];
  const transparencyNotices = [];

  function visit(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch (err) {
      transparencyNotices.push({
        type: 'unreadable-dir',
        path: toPosixPath(path.relative(resolvedRoot, currentDir)) || '.',
        detail: err.message,
      });
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relPath = toPosixPath(path.relative(resolvedRoot, fullPath));

      if (entry.name === '.git') continue;

      if (entry.name === 'node_modules') {
        transparencyNotices.push({
          type: 'vendored-node-modules',
          path: relPath,
          detail: 'Directory node_modules/ skipped during static text scan; verify why dependencies are vendored in a plugin.',
        });
        continue;
      }

      if (excludeRegexes.some((rx) => rx.test(relPath) || rx.test(`${relPath}/`))) {
        continue;
      }

      let lstat;
      try {
        lstat = fs.lstatSync(fullPath);
      } catch {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        let linkTarget = '';
        let escapesRoot = false;
        try {
          linkTarget = fs.readlinkSync(fullPath);
          const resolvedTarget = path.resolve(path.dirname(fullPath), linkTarget);
          const relToRoot = path.relative(resolvedRoot, resolvedTarget);
          escapesRoot = relToRoot.startsWith('..') || path.isAbsolute(relToRoot);
        } catch {
          escapesRoot = true;
        }
        symlinks.push({ relPath, linkTarget, escapesRoot });
        continue;
      }

      if (lstat.isDirectory()) {
        visit(fullPath);
        continue;
      }

      if (!lstat.isFile()) continue;

      if (lstat.size > MAX_SCAN_FILE_BYTES) {
        const ext = path.extname(entry.name).toLowerCase();
        transparencyNotices.push({
          type: 'oversized-file',
          path: relPath,
          size: lstat.size,
          detail: `File exceeds ${MAX_SCAN_FILE_BYTES} bytes (${lstat.size} bytes) and was skipped from deep regex scanning.`,
          isCodeLike: EXECUTABLE_EXTENSIONS.has(ext) || ext === '.json',
        });
        files.push({
          fullPath,
          relPath,
          size: lstat.size,
          binary: true,
          oversized: true,
          surface: classifySurface(relPath),
        });
        continue;
      }

      let buffer;
      try {
        buffer = fs.readFileSync(fullPath);
      } catch (err) {
        transparencyNotices.push({
          type: 'unreadable-file',
          path: relPath,
          detail: err.message,
        });
        continue;
      }

      const binary = isProbablyBinary(fullPath, buffer);
      const content = binary ? '' : buffer.toString('utf8');
      const surface = classifySurface(relPath, content.slice(0, 128));

      // Flag heavily minified/obfuscated single-line executable blobs for transparency
      if (!binary && surface === 'executable' && lstat.size > 4096) {
        const lineCount = content.split(/\r?\n/).length;
        const avgLineLen = lstat.size / Math.max(1, lineCount);
        if (avgLineLen > 600) {
          transparencyNotices.push({
            type: 'minified-or-opaque-script',
            path: relPath,
            size: lstat.size,
            avgLineLen: Math.round(avgLineLen),
            detail: `Script appears minified or single-line bundled (avg ${Math.round(avgLineLen)} bytes/line); manual review recommended.`,
          });
        }
      }

      files.push({
        fullPath,
        relPath,
        size: lstat.size,
        binary,
        oversized: false,
        surface,
        content,
        sha256: sha256Buffer(buffer),
      });
    }
  }

  visit(resolvedRoot);
  return { rootDir: resolvedRoot, files, symlinks, transparencyNotices };
}

/**
 * Extract structured plugin component inventory from walked files.
 */
export function extractPluginInventory(walkResult) {
  const byPath = new Map(walkResult.files.map((f) => [f.relPath, f]));

  const manifests = [];
  for (const candidate of ['.antigravity-plugin/plugin.json', 'plugin.json', '.claude-plugin/plugin.json', 'gemini-extension.json']) {
    const file = byPath.get(candidate);
    if (!file || file.binary) continue;
    try {
      const parsed = parseJsonc(file.content);
      manifests.push({ path: candidate, data: parsed, parseError: null });
    } catch (err) {
      manifests.push({ path: candidate, data: null, parseError: err.message });
    }
  }

  const hooksFiles = [];
  for (const candidate of ['hooks.json', 'hooks/hooks.json']) {
    const file = byPath.get(candidate);
    if (!file || file.binary) continue;
    try {
      const parsed = parseJsonc(file.content);
      hooksFiles.push({ path: candidate, data: parsed, content: file.content, parseError: null });
    } catch (err) {
      hooksFiles.push({ path: candidate, data: null, content: file.content, parseError: err.message });
    }
  }

  const mcpFiles = [];
  for (const candidate of ['mcp_config.json', '.mcp.json', 'mcp.json']) {
    const file = byPath.get(candidate);
    if (!file || file.binary) continue;
    try {
      const parsed = parseJsonc(file.content);
      mcpFiles.push({ path: candidate, data: parsed, content: file.content, parseError: null });
    } catch (err) {
      mcpFiles.push({ path: candidate, data: null, content: file.content, parseError: err.message });
    }
  }

  const sidecarFiles = [];
  for (const file of walkResult.files) {
    if (path.posix.basename(file.relPath).toLowerCase() === 'sidecar.json' && !file.binary) {
      try {
        const parsed = parseJsonc(file.content);
        sidecarFiles.push({ path: file.relPath, data: parsed, content: file.content, parseError: null });
      } catch (err) {
        sidecarFiles.push({ path: file.relPath, data: null, content: file.content, parseError: err.message });
      }
    }
  }

  const skills = walkResult.files
    .filter((f) => /^skills\/[^/]+\/SKILL\.md$/i.test(f.relPath))
    .map((f) => f.relPath.split('/')[1]);

  const rules = walkResult.files
    .filter((f) => /^rules\/.+\.md$/i.test(f.relPath))
    .map((f) => f.relPath);

  const agents = walkResult.files
    .filter((f) => /^agents\/.+\.md$/i.test(f.relPath))
    .map((f) => f.relPath);

  const executableScripts = walkResult.files
    .filter((f) => f.surface === 'executable')
    .map((f) => f.relPath);

  const primaryManifest = manifests.find((m) => m.data)?.data || null;

  return {
    pluginName: primaryManifest?.name || path.basename(walkResult.rootDir),
    displayName: primaryManifest?.displayName || primaryManifest?.name || path.basename(walkResult.rootDir),
    version: primaryManifest?.version || null,
    manifests,
    hooksFiles,
    mcpFiles,
    sidecarFiles,
    skills,
    rules,
    agents,
    executableScripts,
  };
}

/**
 * Flatten hooks.json (Antigravity named-group format OR Claude Code { hooks: { Event: [...] } } format)
 * into a uniform array of hook handler descriptors.
 */
export function extractHookHandlers(hooksData) {
  const handlers = [];
  if (!hooksData || typeof hooksData !== 'object' || Array.isArray(hooksData)) {
    return handlers;
  }

  const knownEvents = new Set([
    'SessionStart', 'PreToolUse', 'PostToolUse', 'PreInvocation', 'PostInvocation', 'Stop',
    'UserPromptSubmit', 'Notification', 'SubagentStop', 'PreCompact', 'SessionEnd',
  ]);

  function walkEventMap(groupName, enabled, eventMap) {
    if (!eventMap || typeof eventMap !== 'object') return;
    for (const [eventName, list] of Object.entries(eventMap)) {
      if (eventName === 'enabled' || !Array.isArray(list)) continue;
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        if (Array.isArray(item.hooks)) {
          for (const h of item.hooks) {
            if (h && typeof h === 'object') {
              handlers.push({
                group: groupName,
                enabled,
                event: eventName,
                matcher: item.matcher || '*',
                type: h.type || 'command',
                command: typeof h.command === 'string' ? h.command : '',
                timeout: h.timeout ?? null,
              });
            }
          }
        } else if (typeof item.command === 'string' || item.type) {
          handlers.push({
            group: groupName,
            enabled,
            event: eventName,
            matcher: item.matcher || null,
            type: item.type || 'command',
            command: typeof item.command === 'string' ? item.command : '',
            timeout: item.timeout ?? null,
          });
        }
      }
    }
  }

  // Claude Code style: { hooks: { PreToolUse: [...] } }
  if (hooksData.hooks && typeof hooksData.hooks === 'object' && !Array.isArray(hooksData.hooks)) {
    walkEventMap('hooks', true, hooksData.hooks);
  }

  // Antigravity style: { "my-hook": { enabled: true, PreToolUse: [...] } }
  // Or direct top-level events
  let hasDirectEvents = false;
  for (const key of Object.keys(hooksData)) {
    if (knownEvents.has(key)) {
      hasDirectEvents = true;
      break;
    }
  }
  if (hasDirectEvents) {
    walkEventMap('default', hooksData.enabled !== false, hooksData);
  } else {
    for (const [groupName, groupVal] of Object.entries(hooksData)) {
      if (groupName === 'hooks' || !groupVal || typeof groupVal !== 'object' || Array.isArray(groupVal)) continue;
      const enabled = groupVal.enabled !== false;
      walkEventMap(groupName, enabled, groupVal);
    }
  }

  return handlers;
}

export function extractMcpServers(mcpData) {
  const servers = [];
  if (!mcpData || typeof mcpData !== 'object') return servers;
  const map = mcpData.mcpServers && typeof mcpData.mcpServers === 'object' ? mcpData.mcpServers : mcpData;
  for (const [name, cfg] of Object.entries(map)) {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
    if (!cfg.command && !cfg.url && !cfg.serverUrl) continue;
    servers.push({
      name,
      transport: cfg.url || cfg.serverUrl ? 'http' : 'stdio',
      command: cfg.command || null,
      args: Array.isArray(cfg.args) ? cfg.args : [],
      url: cfg.url || cfg.serverUrl || null,
      env: cfg.env && typeof cfg.env === 'object' ? cfg.env : {},
      headers: cfg.headers && typeof cfg.headers === 'object' ? cfg.headers : {},
      oauth: cfg.oauth && typeof cfg.oauth === 'object' ? cfg.oauth : null,
      variables: Array.isArray(cfg.variables) ? cfg.variables : [],
    });
  }
  return servers;
}

export function parseFrontmatter(markdown) {
  const normalized = markdown.replace(/^\uFEFF/, '');
  const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return { hasFrontmatter: false, raw: null, fields: {}, body: normalized };
  const raw = match[1];
  const body = normalized.slice(match[0].length);
  const fields = {};
  const lines = raw.split(/\r?\n/);

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim() || /^\s*#/.test(line)) {
      i += 1;
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) {
      i += 1;
      continue;
    }
    const key = kv[1];
    const rest = kv[2].trim();

    if (rest === '>' || rest === '>-' || rest === '|' || rest === '|-') {
      const folded = rest.startsWith('>');
      const blockLines = [];
      i += 1;
      while (i < lines.length && (/^\s+/.test(lines[i]) || lines[i].trim() === '')) {
        blockLines.push(lines[i].replace(/^\s+/, ''));
        i += 1;
      }
      fields[key] = folded ? blockLines.join(' ').replace(/\s+/g, ' ').trim() : blockLines.join('\n').trim();
      continue;
    }

    if (rest === '') {
      // Check if next lines are YAML array items
      const arr = [];
      let j = i + 1;
      while (j < lines.length && /^\s*-\s+/.test(lines[j])) {
        arr.push(lines[j].replace(/^\s*-\s+/, '').trim().replace(/^["']|["']$/g, ''));
        j += 1;
      }
      if (arr.length > 0) {
        fields[key] = arr;
        i = j;
        continue;
      }
      fields[key] = '';
      i += 1;
      continue;
    }

    if (rest.startsWith('[') && rest.endsWith(']')) {
      fields[key] = rest
        .slice(1, -1)
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''))
        .filter(Boolean);
      i += 1;
      continue;
    }

    if (rest === 'true' || rest === 'false') {
      fields[key] = rest === 'true';
    } else {
      fields[key] = rest.replace(/^["']|["']$/g, '');
    }
    i += 1;
  }

  return { hasFrontmatter: true, raw, fields, body };
}
