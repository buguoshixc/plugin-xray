#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractHookHandlers, extractMcpServers, parseFrontmatter, parseJsonc } from './lib/shared.mjs';

const __filename = fileURLToPath(import.meta.url);

// Official Antigravity plugin.json schema allowlist (https://antigravity.google/schemas/v1/plugin.json)
const AGY_ALLOWED_KEYS = new Set([
  '$schema',
  'name',
  'displayName',
  'display_name',
  'description',
  'version',
  'disabled',
  'logo',
  'suggestedPrompts',
  'suggested_prompts',
  'skills',
  'author',
  'homepage',
  'repository',
  'license',
  'keywords',
  'extensions',
]);

const AGY_DEPRECATED_KEYS = new Set(['source', 'sourcePath', 'source_path']);
const FORBIDDEN_DISPLAY_PREFIXES = /^(?:antigravity|gemini|claude|cursor)\b/i;
const FORBIDDEN_DISPLAY_SUFFIXES = /\b(?:plugin|mcp)$/i;
const KEBAB_CASE_RX = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const SEMVER_RX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const LOGO_REL_RX = /^(?![A-Za-z][A-Za-z0-9+.-]*:)(?!\/)\S.*\.([Pp][Nn][Gg]|[Ss][Vv][Gg]|[Jj][Pp][Ee]?[Gg]|[Ww][Ee][Bb][Pp])$/;

export function validatePluginDirectory(targetDir, { strict = false } = {}) {
  const rootDir = path.resolve(targetDir);
  const findings = [];

  const add = (severity, file, code, message) => {
    findings.push({ severity, file, code, message });
  };

  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    add('error', '.', 'DIR_NOT_FOUND', `Plugin directory does not exist: ${rootDir}`);
    return summarize(rootDir, strict, findings);
  }

  const agyNestedPath = path.join(rootDir, '.antigravity-plugin', 'plugin.json');
  const rootManifestPath = path.join(rootDir, 'plugin.json');
  const claudeManifestPath = path.join(rootDir, '.claude-plugin', 'plugin.json');

  const hasAgyNested = fs.existsSync(agyNestedPath);
  const hasRootManifest = fs.existsSync(rootManifestPath);
  const hasClaudeManifest = fs.existsSync(claudeManifestPath);

  if (!hasAgyNested && !hasRootManifest) {
    add('error', 'plugin.json', 'MANIFEST_MISSING', 'Missing Antigravity manifest (plugin.json or .antigravity-plugin/plugin.json).');
    return summarize(rootDir, strict, findings);
  }

  // Multi-tool conflict files that trigger warnings under `agy plugin validate --strict`
  if (hasAgyNested && hasRootManifest) {
    add('warning', 'plugin.json', 'SHADOWED_MANIFEST', 'Root plugin.json is shadowed by .antigravity-plugin/plugin.json.');
  }
  for (const shadowed of ['.mcp.json', 'mcp.json', 'AGENTS.md', 'GEMINI.md', 'hooks/hooks.json']) {
    if (fs.existsSync(path.join(rootDir, shadowed))) {
      add('warning', shadowed, 'OTHER_TOOL_FILE', `File "${shadowed}" is ignored by Antigravity native plugin loader and triggers --strict warnings.`);
    }
  }

  const agyManifestRel = hasAgyNested ? '.antigravity-plugin/plugin.json' : 'plugin.json';
  const agyManifestFull = hasAgyNested ? agyNestedPath : rootManifestPath;

  let agyData = null;
  try {
    agyData = parseJsonc(fs.readFileSync(agyManifestFull, 'utf8'));
  } catch (err) {
    add('error', agyManifestRel, 'MANIFEST_JSON_INVALID', `Failed to parse manifest JSON: ${err.message}`);
    return summarize(rootDir, strict, findings);
  }

  if (!agyData || typeof agyData !== 'object' || Array.isArray(agyData)) {
    add('error', agyManifestRel, 'MANIFEST_NOT_OBJECT', 'Manifest root must be a JSON object.');
    return summarize(rootDir, strict, findings);
  }

  // Check unknown / deprecated keys
  for (const key of Object.keys(agyData)) {
    if (AGY_DEPRECATED_KEYS.has(key)) {
      add('warning', agyManifestRel, 'DEPRECATED_KEY', `Deprecated key "${key}" should not be set manually.`);
    } else if (!AGY_ALLOWED_KEYS.has(key)) {
      add('warning', agyManifestRel, 'UNKNOWN_KEY', `Unrecognized top-level manifest key "${key}" (additionalProperties: false).`);
    }
  }

  // $schema
  if (agyData.$schema !== 'https://antigravity.google/schemas/v1/plugin.json') {
    add('warning', agyManifestRel, 'SCHEMA_URL', '$schema should be "https://antigravity.google/schemas/v1/plugin.json".');
  }

  // name
  if (typeof agyData.name !== 'string' || !agyData.name.trim()) {
    add('error', agyManifestRel, 'NAME_REQUIRED', 'Manifest "name" is required.');
  } else if (!KEBAB_CASE_RX.test(agyData.name)) {
    add('warning', agyManifestRel, 'NAME_FORMAT', `Manifest "name" ("${agyData.name}") must be lowercase kebab-case.`);
  }

  // displayName
  if (typeof agyData.displayName !== 'string' || !agyData.displayName.trim()) {
    add('warning', agyManifestRel, 'DISPLAY_NAME_MISSING', 'Manifest "displayName" is recommended for Marketplace presentation.');
  } else {
    if (FORBIDDEN_DISPLAY_PREFIXES.test(agyData.displayName)) {
      add('warning', agyManifestRel, 'DISPLAY_NAME_PREFIX', `displayName "${agyData.displayName}" must not start with Antigravity/Gemini/Claude/Cursor.`);
    }
    if (FORBIDDEN_DISPLAY_SUFFIXES.test(agyData.displayName)) {
      add('warning', agyManifestRel, 'DISPLAY_NAME_SUFFIX', `displayName "${agyData.displayName}" must not end with Plugin or MCP.`);
    }
  }

  // version
  if (typeof agyData.version !== 'string' || !SEMVER_RX.test(agyData.version)) {
    add('warning', agyManifestRel, 'VERSION_FORMAT', `Manifest "version" ("${agyData.version ?? ''}") should be valid Semantic Versioning.`);
  }

  // description
  if (typeof agyData.description !== 'string' || !agyData.description.trim()) {
    add('warning', agyManifestRel, 'DESCRIPTION_MISSING', 'Manifest "description" is missing.');
  } else if (agyData.description.length < 120 || agyData.description.length > 160) {
    add('warning', agyManifestRel, 'DESCRIPTION_LENGTH', `Manifest "description" length is ${agyData.description.length} chars (recommended 120-160 chars).`);
  }

  // suggestedPrompts
  if (agyData.suggestedPrompts !== undefined) {
    if (!Array.isArray(agyData.suggestedPrompts)) {
      add('error', agyManifestRel, 'PROMPTS_TYPE', '"suggestedPrompts" must be an array of strings.');
    } else {
      if (agyData.suggestedPrompts.length > 3) {
        add('warning', agyManifestRel, 'PROMPTS_MAX', `"suggestedPrompts" has ${agyData.suggestedPrompts.length} items (maximum 3).`);
      }
      for (const p of agyData.suggestedPrompts) {
        if (typeof p !== 'string' || !p.trim()) {
          add('error', agyManifestRel, 'PROMPT_EMPTY', '"suggestedPrompts" items must be non-empty strings.');
        }
      }
    }
  }

  // logo
  if (typeof agyData.logo !== 'string' || !agyData.logo.trim()) {
    add('warning', agyManifestRel, 'LOGO_MISSING', 'Manifest "logo" path is recommended (e.g. "assets/logo.svg").');
  } else if (!LOGO_REL_RX.test(agyData.logo)) {
    add('warning', agyManifestRel, 'LOGO_FORMAT', `Logo path "${agyData.logo}" must be a relative image path (.svg/.png/.jpg/.jpeg/.webp).`);
  } else {
    const logoFull = path.join(rootDir, agyData.logo);
    if (!fs.existsSync(logoFull)) {
      add('error', agyData.logo, 'LOGO_NOT_FOUND', `Logo file does not exist: ${agyData.logo}`);
    } else if (agyData.logo.toLowerCase().endsWith('.svg')) {
      const svgText = fs.readFileSync(logoFull, 'utf8');
      if (!/viewBox\s*=\s*["']0\s+0\s+128\s+128["']/i.test(svgText)) {
        add('warning', agyData.logo, 'LOGO_SVG_VIEWBOX', 'SVG logo should use a 128x128 square viewBox="0 0 128 128".');
      }
    }
  }

  // author
  if (agyData.author !== undefined) {
    if (typeof agyData.author === 'object' && agyData.author !== null && !Array.isArray(agyData.author)) {
      for (const k of Object.keys(agyData.author)) {
        if (!['name', 'email', 'url'].includes(k)) {
          add('error', agyManifestRel, 'AUTHOR_UNKNOWN_KEY', `Invalid key "${k}" inside author object.`);
        }
      }
      if (agyData.author.url && !/^https:\/\//.test(agyData.author.url)) {
        add('warning', agyManifestRel, 'AUTHOR_URL_HTTPS', 'author.url must start with https://.');
      }
    } else if (typeof agyData.author !== 'string') {
      add('error', agyManifestRel, 'AUTHOR_TYPE', 'author must be a string or object.');
    }
  }

  // Validate dual-publish .claude-plugin/plugin.json if present
  if (hasClaudeManifest) {
    try {
      const claudeData = parseJsonc(fs.readFileSync(claudeManifestPath, 'utf8'));
      if (!claudeData || typeof claudeData !== 'object') {
        add('error', '.claude-plugin/plugin.json', 'CLAUDE_MANIFEST_INVALID', 'Claude plugin manifest must be a JSON object.');
      } else {
        if (claudeData.name !== agyData.name) {
          add('warning', '.claude-plugin/plugin.json', 'DUAL_NAME_MISMATCH', `Claude manifest name "${claudeData.name}" differs from Antigravity manifest name "${agyData.name}".`);
        }
        if (claudeData.version !== agyData.version) {
          add('warning', '.claude-plugin/plugin.json', 'DUAL_VERSION_MISMATCH', `Claude manifest version "${claudeData.version}" differs from Antigravity manifest version "${agyData.version}".`);
        }
      }
    } catch (err) {
      add('error', '.claude-plugin/plugin.json', 'CLAUDE_MANIFEST_PARSE', `Failed to parse .claude-plugin/plugin.json: ${err.message}`);
    }
  }

  // Validate skills/*/SKILL.md
  const skillsDir = path.join(rootDir, 'skills');
  if (fs.existsSync(skillsDir) && fs.statSync(skillsDir).isDirectory()) {
    for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const skillFile = path.join(skillsDir, entry.name, 'SKILL.md');
      const rel = `skills/${entry.name}/SKILL.md`;
      if (!fs.existsSync(skillFile)) {
        add('error', rel, 'SKILL_MD_MISSING', `Skill folder "skills/${entry.name}" is missing SKILL.md.`);
        continue;
      }
      const md = fs.readFileSync(skillFile, 'utf8');
      const fm = parseFrontmatter(md);
      if (!fm.hasFrontmatter) {
        add('error', rel, 'SKILL_FRONTMATTER_MISSING', 'SKILL.md must start with YAML frontmatter.');
        continue;
      }
      if (fm.fields.name !== entry.name) {
        add('error', rel, 'SKILL_NAME_MISMATCH', `SKILL.md frontmatter name "${fm.fields.name ?? ''}" must match parent directory "${entry.name}".`);
      }
      if (!KEBAB_CASE_RX.test(String(fm.fields.name || ''))) {
        add('warning', rel, 'SKILL_NAME_FORMAT', `Skill name "${fm.fields.name ?? ''}" must be lowercase kebab-case.`);
      }
      if (typeof fm.fields.description !== 'string' || !fm.fields.description.trim()) {
        add('error', rel, 'SKILL_DESC_MISSING', 'SKILL.md frontmatter requires a non-empty description.');
      } else if (fm.fields.description.length > 1024) {
        add('warning', rel, 'SKILL_DESC_TOO_LONG', `SKILL.md description exceeds 1024 chars (${fm.fields.description.length}).`);
      }
    }
  }

  // Validate rules/*.md
  const rulesDir = path.join(rootDir, 'rules');
  if (fs.existsSync(rulesDir) && fs.statSync(rulesDir).isDirectory()) {
    for (const entry of fs.readdirSync(rulesDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.md')) continue;
      const rel = `rules/${entry.name}`;
      const md = fs.readFileSync(path.join(rulesDir, entry.name), 'utf8');
      const fm = parseFrontmatter(md);
      if (entry.name === 'AGENTS.md' || entry.name === 'GEMINI.md') {
        if (fm.hasFrontmatter) {
          add('warning', rel, 'AGENTS_MD_FRONTMATTER', `${rel} should be plain Markdown without YAML frontmatter.`);
        }
      } else if (fm.hasFrontmatter) {
        if (Array.isArray(fm.fields.globs)) {
          add('error', rel, 'RULE_GLOBS_ARRAY', `${rel} "globs" must be a comma-separated string, never a YAML array.`);
        }
      }
    }
  }

  // Validate hooks.json if present
  const hooksPath = path.join(rootDir, 'hooks.json');
  if (fs.existsSync(hooksPath)) {
    try {
      const hooksData = parseJsonc(fs.readFileSync(hooksPath, 'utf8'));
      const handlers = extractHookHandlers(hooksData);
      for (const h of handlers) {
        if (h.command && h.command.includes('${PLUGIN_ROOT}')) {
          add('warning', 'hooks.json', 'HOOK_PLUGIN_ROOT', 'hooks.json commands should use relative paths (e.g. ./scripts/...) rather than ${PLUGIN_ROOT}.');
        }
      }
    } catch (err) {
      add('error', 'hooks.json', 'HOOKS_JSON_INVALID', `Failed to parse hooks.json: ${err.message}`);
    }
  }

  // Validate mcp_config.json if present
  const mcpPath = path.join(rootDir, 'mcp_config.json');
  if (fs.existsSync(mcpPath)) {
    try {
      const mcpData = parseJsonc(fs.readFileSync(mcpPath, 'utf8'));
      const servers = extractMcpServers(mcpData);
      for (const srv of servers) {
        const allArgs = [srv.command, ...srv.args].filter(Boolean).join(' ');
        if (/(?:^|\s)(?:\/Users\/|\/home\/|C:\\)/i.test(allArgs)) {
          add('error', 'mcp_config.json', 'MCP_HARDCODED_PATH', `MCP server "${srv.name}" contains hardcoded absolute path; use \${PLUGIN_ROOT} or \${PLUGIN_DATA}.`);
        }
      }
    } catch (err) {
      add('error', 'mcp_config.json', 'MCP_JSON_INVALID', `Failed to parse mcp_config.json: ${err.message}`);
    }
  }

  // README.md presence check
  if (!fs.existsSync(path.join(rootDir, 'README.md'))) {
    add('warning', 'README.md', 'README_MISSING', 'README.md is recommended for pre-install documentation.');
  }

  return summarize(rootDir, strict, findings, agyManifestRel);
}

function summarize(rootDir, strict, findings, manifest = null) {
  const errors = findings.filter((f) => f.severity === 'error');
  const warnings = findings.filter((f) => f.severity === 'warning');
  const ok = errors.length === 0 && (!strict || warnings.length === 0);
  return {
    rootDir,
    manifest,
    strict,
    ok,
    errorCount: errors.length,
    warningCount: warnings.length,
    findings,
  };
}

function main() {
  const args = process.argv.slice(2);
  let strict = false;
  let json = false;
  let target = '.';

  for (const arg of args) {
    if (arg === '--strict') strict = true;
    else if (arg === '--json') json = true;
    else if (!arg.startsWith('-')) target = arg;
  }

  const result = validatePluginDirectory(target, { strict });

  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    console.log(`Plugin Validation (${result.strict ? 'strict' : 'standard'}): ${result.rootDir}`);
    console.log(`Manifest: ${result.manifest || 'none'}`);
    console.log(`Errors: ${result.errorCount}, Warnings: ${result.warningCount}`);
    for (const f of result.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.file} (${f.code}): ${f.message}`);
    }
    console.log(result.ok ? 'PASS: Plugin passed validation.' : 'FAIL: Plugin validation failed.');
  }

  process.exit(result.ok ? 0 : 1);
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  main();
}
