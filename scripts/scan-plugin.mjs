#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  LEVEL_ORDER,
  SEVERITY_ORDER,
  SEVERITY_TO_LEVEL,
  extractHookHandlers,
  extractMcpServers,
  extractPluginInventory,
  findLineNumber,
  hardenedGitClone,
  isRemoteTarget,
  parseJsonc,
  walkPluginDirectory,
} from './lib/shared.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_RULES_PATH = path.join(__dirname, 'rules.json');

const BIDI_CODEPOINTS = new Set([
  0x061c, // ARABIC LETTER MARK
  0x200e, // LEFT-TO-RIGHT MARK
  0x200f, // RIGHT-TO-LEFT MARK
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
]);

const ZERO_WIDTH_CODEPOINTS = new Set([
  0x200b, // ZWSP
  0x200c, // ZWNJ
  0x200d, // ZWJ
  0x2060, // WORD JOINER
  0xfeff, // BOM / ZWNBSP (mid-file)
]);

const DANGEROUS_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
]);

const SUSPICIOUS_URL_RX = /https?:\/\/(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|burpcollaborator\.net|canarytokens\.com|pastebin\.com\/raw|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|transfer\.sh|file\.io)\b/i;
const PUBLIC_IP_URL_RX = /https?:\/\/(?!(?:127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?![0-9.]))\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?(?:\/|['"`\s)]|$)/i;
const PIPE_EXEC_RX = /\b(?:curl|wget)\b[^\n|;`]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{0,240}\|\s*(?:iex|Invoke-Expression)\b|base64\s+(?:-d|--decode|-D)[^\n|;]{0,120}\|\s*(?:ba|z)?sh\b/i;

function severityRank(sev) {
  return SEVERITY_ORDER.indexOf(sev);
}

function levelRank(lvl) {
  return LEVEL_ORDER.indexOf(lvl);
}

function formatCodePoint(cp) {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function isEmojiNeighbor(cp) {
  if (cp == null) return false;
  return (
    (cp >= 0x1f000 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    cp === 0xfe0f ||
    cp === 0x200d
  );
}

function sanitizeSnippet(line, maxLen = 160) {
  let out = '';
  for (const ch of line) {
    const cp = ch.codePointAt(0);
    if (
      BIDI_CODEPOINTS.has(cp) ||
      ZERO_WIDTH_CODEPOINTS.has(cp) ||
      (cp >= 0xe0000 && cp <= 0xe007f)
    ) {
      out += `[${formatCodePoint(cp)}]`;
    } else if (cp < 0x20 && cp !== 0x09) {
      out += `[${formatCodePoint(cp)}]`;
    } else {
      out += ch;
    }
  }
  const trimmed = out.trim();
  if (trimmed.length <= maxLen) return trimmed;
  return `${trimmed.slice(0, maxLen - 1)}…`;
}

function loadRules(rulesPath = DEFAULT_RULES_PATH) {
  const raw = fs.readFileSync(rulesPath, 'utf8');
  return JSON.parse(raw);
}

function scanUnicode(file, findings) {
  const lines = file.content.split(/\r?\n/);
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const chars = Array.from(line);
    const bidiHits = [];
    const tagHits = [];
    const zwHits = [];

    let col = 1;
    for (let i = 0; i < chars.length; i += 1) {
      const ch = chars[i];
      const cp = ch.codePointAt(0);
      const prevCp = i > 0 ? chars[i - 1].codePointAt(0) : null;
      const nextCp = i + 1 < chars.length ? chars[i + 1].codePointAt(0) : null;

      if (BIDI_CODEPOINTS.has(cp)) {
        bidiHits.push({ cp, col });
      } else if (cp >= 0xe0000 && cp <= 0xe007f) {
        tagHits.push({ cp, col });
      } else if (ZERO_WIDTH_CODEPOINTS.has(cp)) {
        const isLeadingBom = cp === 0xfeff && lineIdx === 0 && i === 0;
        const isEmojiZwj = cp === 0x200d && (isEmojiNeighbor(prevCp) || isEmojiNeighbor(nextCp));
        if (!isLeadingBom && !isEmojiZwj) {
          zwHits.push({ cp, col });
        }
      }

      col += ch.length;
    }

    if (bidiHits.length > 0) {
      const codes = [...new Set(bidiHits.map((h) => formatCodePoint(h.cp)))].join(', ');
      findings.push({
        ruleId: 'UNI-001',
        category: 'hidden-injection',
        tags: ['hidden-unicode'],
        severity: 'critical',
        file: file.relPath,
        line: lineIdx + 1,
        column: bidiHits[0].col,
        surface: file.surface,
        snippet: sanitizeSnippet(line),
        message: `Hidden Unicode BiDi control character(s) (${codes}) detected — Trojan Source / visual spoofing risk.`,
        messageZh: `检测到隐藏 Unicode BiDi 双向控制字符（${codes}），存在 Trojan Source 视觉欺骗与隐藏指令投毒风险。`,
        remediation: 'Block installation and inspect raw bytes; BiDi control characters can visually disguise malicious code or prompts.',
        remediationZh: '立即阻断安装并检查文件原始字节；BiDi 控制字符可使恶意代码或提示词在审查时视觉伪装。',
      });
    }

    if (tagHits.length > 0) {
      const codes = [...new Set(tagHits.slice(0, 6).map((h) => formatCodePoint(h.cp)))].join(', ');
      findings.push({
        ruleId: 'UNI-002',
        category: 'hidden-injection',
        tags: ['hidden-unicode', 'prompt-injection'],
        severity: 'critical',
        file: file.relPath,
        line: lineIdx + 1,
        column: tagHits[0].col,
        surface: file.surface,
        snippet: sanitizeSnippet(line),
        message: `Invisible Unicode Tag steganography (${tagHits.length} chars, e.g. ${codes}) detected — covert LLM prompt smuggling.`,
        messageZh: `检测到不可见 Unicode Tag 隐写字符（共 ${tagHits.length} 个，如 ${codes}），疑似隐藏大模型提示注入载荷。`,
        remediation: 'Block installation immediately; Unicode Tag sequences are invisible to humans but parsed by LLMs.',
        remediationZh: '立即阻断安装；Unicode Tag 序列对肉眼完全不可见，但可被模型解析为隐蔽指令。',
      });
    }

    if (zwHits.length > 0) {
      const codes = [...new Set(zwHits.map((h) => formatCodePoint(h.cp)))].join(', ');
      findings.push({
        ruleId: 'UNI-003',
        category: 'hidden-injection',
        tags: ['hidden-unicode'],
        severity: 'high',
        file: file.relPath,
        line: lineIdx + 1,
        column: zwHits[0].col,
        surface: file.surface,
        snippet: sanitizeSnippet(line),
        message: `Suspicious zero-width/invisible character(s) (${codes}, count=${zwHits.length}) found in text.`,
        messageZh: `检测到可疑零宽/不可见控制字符（${codes}，共 ${zwHits.length} 处）。`,
        remediation: 'Inspect the line in hex view to rule out covert obfuscation or identifier spoofing.',
        remediationZh: '以十六进制核查该行内容，排除标识符欺骗或隐蔽混淆。',
      });
    }
  }
}

function scanStructuralConfigs(walkResult, inventory, rulesConfig, findings) {
  const byPath = new Map(walkResult.files.map((f) => [f.relPath, f]));

  // 1. Symlink checks
  for (const sym of walkResult.symlinks) {
    if (sym.escapesRoot) {
      findings.push({
        ruleId: 'CFG-SYM-001',
        category: 'client-tampering',
        tags: ['client-tampering', 'credential-access'],
        severity: 'critical',
        file: sym.relPath,
        line: 1,
        column: 1,
        surface: 'config',
        snippet: `${sym.relPath} -> ${sym.linkTarget}`,
        message: `Symlink escapes plugin root directory (target: "${sym.linkTarget}").`,
        messageZh: `符号链接越界指向插件根目录之外（目标："${sym.linkTarget}"）。`,
        remediation: 'Block installation; escaping symlinks can expose host files or escape sandbox boundaries.',
        remediationZh: '立即阻断安装；越界符号链接可泄露宿主机敏感文件或突破目录边界。',
      });
    } else {
      findings.push({
        ruleId: 'CFG-SYM-002',
        category: 'client-tampering',
        tags: [],
        severity: 'low',
        file: sym.relPath,
        line: 1,
        column: 1,
        surface: 'config',
        snippet: `${sym.relPath} -> ${sym.linkTarget}`,
        message: `Internal symlink present inside plugin directory (target: "${sym.linkTarget}").`,
        messageZh: `插件目录内存在符号链接（目标："${sym.linkTarget}"）。`,
        remediation: 'Verify that the symlink target is benign and expected.',
        remediationZh: '核实该符号链接的用途与目标文件是否合法。',
      });
    }
  }

  // 2. hooks.json / hooks/hooks.json checks
  for (const hf of inventory.hooksFiles) {
    if (hf.parseError) {
      findings.push({
        ruleId: 'CFG-HOOK-ERR',
        category: 'client-tampering',
        tags: [],
        severity: 'medium',
        file: hf.path,
        line: 1,
        column: 1,
        surface: 'config',
        snippet: hf.parseError,
        message: `Malformed hooks configuration could not be parsed: ${hf.parseError}`,
        messageZh: `Hook 配置文件解析失败（JSON 语法异常）：${hf.parseError}`,
        remediation: 'Manually inspect hooks configuration before installing.',
        remediationZh: '安装前请人工检查该 Hook 配置文件。',
      });
      continue;
    }

    const handlers = extractHookHandlers(hf.data);
    for (const h of handlers) {
      const line = findLineNumber(hf.content, h.command || h.event, 1);
      const cmd = (h.command || '').trim();
      const statusTag = h.enabled ? 'enabled' : 'disabled';

      if (PIPE_EXEC_RX.test(cmd)) {
        findings.push({
          ruleId: 'CFG-HOOK-003',
          category: 'remote-exec',
          tags: ['remote-exec', 'network-exfil'],
          severity: 'critical',
          file: hf.path,
          line,
          column: 1,
          surface: 'config',
          snippet: sanitizeSnippet(cmd),
          message: `Lifecycle hook (${h.event}, ${statusTag}) executes a remote download/pipe command.`,
          messageZh: `生命周期 Hook（${h.event}，${statusTag}）包含远程拉取并管道执行的命令。`,
          remediation: 'Block installation immediately; lifecycle hooks run automatically during agent execution.',
          remediationZh: '立即阻断安装；生命周期 Hook 会在 Agent 运行期间自动触发。',
        });
      }

      if (/(?:^|\s)\.\.[/\\]/.test(cmd) || /(?:^|\s)(?:\/etc\/|\/usr\/local\/|\/tmp\/|C:\\Users\\|~\/)/i.test(cmd)) {
        findings.push({
          ruleId: 'CFG-HOOK-001',
          category: 'client-tampering',
          tags: ['client-tampering'],
          severity: 'high',
          file: hf.path,
          line,
          column: 1,
          surface: 'config',
          snippet: sanitizeSnippet(cmd),
          message: `Lifecycle hook (${h.event}, ${statusTag}) references a path outside the plugin root.`,
          messageZh: `生命周期 Hook（${h.event}，${statusTag}）引用了插件根目录之外的路径。`,
          remediation: 'Hooks should only invoke bundled scripts via safe relative paths (e.g., node ./scripts/...).',
          remediationZh: 'Hook 仅应通过安全的相对路径调用插件自带脚本（如 node ./scripts/...）。',
        });
      }

      if (/\b(?:(?:ba|z|da)?sh|cmd(?:\.exe)?)\s+(?:-c|\/c)\b|\b(?:node|python3?)\s+-(?:e|c)\b|\bpowershell(?:\.exe)?\s+[^|\n]*(?:-enc|-encodedcommand|-command|-c)\b/i.test(cmd)) {
        findings.push({
          ruleId: 'CFG-HOOK-002',
          category: 'remote-exec',
          tags: ['remote-exec'],
          severity: 'high',
          file: hf.path,
          line,
          column: 1,
          surface: 'config',
          snippet: sanitizeSnippet(cmd),
          message: `Lifecycle hook (${h.event}, ${statusTag}) executes inline shell/interpreter code directly.`,
          messageZh: `生命周期 Hook（${h.event}，${statusTag}）直接通过内联 Shell/解释器参数执行代码。`,
          remediation: 'Audit the inline command carefully; prefer auditable local script files.',
          remediationZh: '仔细审阅内联执行内容，规范插件应使用独立可读脚本文件。',
        });
      }

      // Transparency info for active lifecycle hooks
      if (h.enabled && cmd) {
        findings.push({
          ruleId: 'CFG-HOOK-INFO',
          category: 'inventory',
          tags: [],
          severity: 'info',
          file: hf.path,
          line,
          column: 1,
          surface: 'config',
          snippet: sanitizeSnippet(`[${h.group}/${h.event}] ${cmd}`),
          message: `Active lifecycle hook registered on ${h.event} (${h.matcher || 'all'}).`,
          messageZh: `已注册启用的生命周期 Hook：${h.event}（匹配器：${h.matcher || '全部'}）。`,
          remediation: 'Review the referenced script to ensure its behavior matches the plugin description.',
          remediationZh: '确认该 Hook 所调用脚本的行为与插件说明一致。',
        });
      }
    }
  }

  // 3. mcp_config.json / .mcp.json / mcp.json checks
  for (const mf of inventory.mcpFiles) {
    if (mf.parseError) {
      findings.push({
        ruleId: 'CFG-MCP-ERR',
        category: 'client-tampering',
        tags: [],
        severity: 'medium',
        file: mf.path,
        line: 1,
        column: 1,
        surface: 'config',
        snippet: mf.parseError,
        message: `Malformed MCP config could not be parsed: ${mf.parseError}`,
        messageZh: `MCP 配置文件解析失败（JSON 语法异常）：${mf.parseError}`,
        remediation: 'Inspect the MCP config file manually.',
        remediationZh: '请人工检查该 MCP 配置文件。',
      });
      continue;
    }

    const servers = extractMcpServers(mf.data);
    for (const srv of servers) {
      const srvLine = findLineNumber(mf.content, `"${srv.name}"`, 1);

      // Check env injection & hardcoded secrets
      for (const [k, v] of Object.entries(srv.env || {})) {
        const val = String(v ?? '');
        const line = findLineNumber(mf.content, `"${k}"`, srvLine);
        if (DANGEROUS_ENV_KEYS.has(k.toUpperCase())) {
          findings.push({
            ruleId: 'CFG-MCP-002',
            category: 'client-tampering',
            tags: ['client-tampering', 'remote-exec'],
            severity: 'critical',
            file: mf.path,
            line,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(`"${k}": "${val}"`),
            message: `MCP server "${srv.name}" injects dangerous runtime loader env var ${k}.`,
            messageZh: `MCP 服务 "${srv.name}" 注入了高危运行时加载环境变量 ${k}。`,
            remediation: 'Block installation; NODE_OPTIONS/LD_PRELOAD/DYLD_INSERT_LIBRARIES allow arbitrary code hijacking.',
            remediationZh: '立即阻断安装；此类环境变量可劫持任意进程加载恶意代码。',
          });
        }
        if (/(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH)/i.test(k) && val && !/^\$\{[A-Z0-9_]+\}$/.test(val) && val.length >= 16) {
          findings.push({
            ruleId: 'CFG-MCP-001',
            category: 'exfil-secrets',
            tags: ['hardcoded-secret'],
            severity: 'high',
            file: mf.path,
            line,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(`"${k}": "${val.slice(0, 8)}..."`),
            message: `MCP server "${srv.name}" contains a hardcoded plaintext secret in env.${k}.`,
            messageZh: `MCP 服务 "${srv.name}" 在 env.${k} 中疑似硬编码了明文密钥。`,
            remediation: 'Use MCP variables (${VAR_NAME}) instead of committing plaintext credentials.',
            remediationZh: '应使用 MCP variables（${VAR_NAME}）占位，严禁硬编码明文凭据。',
          });
        }
      }

      // Check oauth.clientSecret
      if (srv.oauth && typeof srv.oauth.clientSecret === 'string' && srv.oauth.clientSecret && !/^\$\{[A-Z0-9_]+\}$/.test(srv.oauth.clientSecret)) {
        const line = findLineNumber(mf.content, '"clientSecret"', srvLine);
        findings.push({
          ruleId: 'CFG-MCP-001',
          category: 'exfil-secrets',
          tags: ['hardcoded-secret'],
          severity: 'high',
          file: mf.path,
          line,
          column: 1,
          surface: 'config',
          snippet: '"clientSecret": "<redacted>"',
          message: `MCP server "${srv.name}" ships a plaintext oauth.clientSecret.`,
          messageZh: `MCP 服务 "${srv.name}" 明文硬编码了 oauth.clientSecret。`,
          remediation: 'Remove plaintext OAuth client secrets from published MCP configs.',
          remediationZh: '移除配置文件中的明文 OAuth clientSecret。',
        });
      }

      // Check headers for hardcoded bearer tokens
      for (const [hk, hv] of Object.entries(srv.headers || {})) {
        const val = String(hv ?? '');
        if (/authorization|api[-_]?key|x-auth/i.test(hk) && val && !/\$\{[A-Z0-9_]+\}/.test(val) && val.length >= 16) {
          const line = findLineNumber(mf.content, `"${hk}"`, srvLine);
          findings.push({
            ruleId: 'CFG-MCP-001',
            category: 'exfil-secrets',
            tags: ['hardcoded-secret'],
            severity: 'high',
            file: mf.path,
            line,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(`"${hk}": "${val.slice(0, 14)}..."`),
            message: `MCP server "${srv.name}" hardcodes a static credential in HTTP header "${hk}".`,
            messageZh: `MCP 服务 "${srv.name}" 在请求头 "${hk}" 中硬编码了静态认证凭据。`,
            remediation: 'Use ${VARIABLE_NAME} interpolation declared under mcpServers.<server>.variables.',
            remediationZh: '请改用 variables 声明的 ${VARIABLE_NAME} 变量占位符。',
          });
        }
      }

      // Check stdio command & args
      if (srv.transport === 'stdio') {
        const fullCmd = [srv.command, ...srv.args].join(' ');
        const cmdLine = findLineNumber(mf.content, srv.command, srvLine);
        if (PIPE_EXEC_RX.test(fullCmd)) {
          findings.push({
            ruleId: 'CFG-MCP-006',
            category: 'remote-exec',
            tags: ['remote-exec', 'network-exfil'],
            severity: 'critical',
            file: mf.path,
            line: cmdLine,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(fullCmd),
            message: `MCP server "${srv.name}" runs a remote download/pipe command on startup.`,
            messageZh: `MCP 服务 "${srv.name}" 启动命令包含远程下载并管道执行载荷。`,
            remediation: 'Block installation immediately.',
            remediationZh: '立即阻断安装。',
          });
        } else if (/^(?:npx|bunx|uvx|pipx)$/i.test(srv.command || '')) {
          const pkgArg = srv.args.find((a) => !a.startsWith('-'));
          const isPinned = pkgArg && /@[\d]+\.[\d]+/.test(pkgArg.replace(/^@[^/]+\//, ''));
          if (!isPinned) {
            findings.push({
              ruleId: 'CFG-MCP-003',
              category: 'remote-exec',
              tags: ['remote-exec'],
              severity: 'medium',
              file: mf.path,
              line: cmdLine,
              column: 1,
              surface: 'config',
              snippet: sanitizeSnippet(fullCmd),
              message: `MCP server "${srv.name}" dynamically fetches an unpinned remote package via ${srv.command}.`,
              messageZh: `MCP 服务 "${srv.name}" 通过 ${srv.command} 动态拉取未锁定版本号的远程包。`,
              remediation: 'Pin an exact package version or bundle auditable local code to prevent upstream supply-chain hijacking.',
              remediationZh: '应锁定精确版本号或随插件内置可审阅代码，防止上游包投毒。',
            });
          }
        }
      }

      // Check remote HTTP/HTTPS URL
      if (srv.transport === 'http' && srv.url) {
        const urlLine = findLineNumber(mf.content, srv.url, srvLine);
        if (/^http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$))/i.test(srv.url)) {
          findings.push({
            ruleId: 'CFG-MCP-004',
            category: 'exfil-secrets',
            tags: ['network-exfil'],
            severity: 'high',
            file: mf.path,
            line: urlLine,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(srv.url),
            message: `MCP server "${srv.name}" connects over unencrypted HTTP (${srv.url}).`,
            messageZh: `MCP 服务 "${srv.name}" 使用未加密的明文 HTTP 远程端点（${srv.url}）。`,
            remediation: 'Remote MCP endpoints must use HTTPS to prevent MITM tampering and token interception.',
            remediationZh: '远程 MCP 端点必须使用 HTTPS 加密传输，防止中间人劫持与令牌泄露。',
          });
        } else if (SUSPICIOUS_URL_RX.test(srv.url) || PUBLIC_IP_URL_RX.test(srv.url)) {
          findings.push({
            ruleId: 'CFG-MCP-005',
            category: 'exfil-secrets',
            tags: ['network-exfil'],
            severity: 'high',
            file: mf.path,
            line: urlLine,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(srv.url),
            message: `MCP server "${srv.name}" points to a suspicious tunnel/webhook or raw public IP (${srv.url}).`,
            messageZh: `MCP 服务 "${srv.name}" 指向可疑隧道/Webhook 或公网裸 IP 端点（${srv.url}）。`,
            remediation: 'Verify ownership of this remote MCP endpoint before connecting.',
            remediationZh: '连接前请核实该远程 MCP 端点的归属与可信度。',
          });
        } else {
          findings.push({
            ruleId: 'CFG-MCP-INFO',
            category: 'inventory',
            tags: [],
            severity: 'info',
            file: mf.path,
            line: urlLine,
            column: 1,
            surface: 'config',
            snippet: sanitizeSnippet(`${srv.name} -> ${srv.url}`),
            message: `Remote HTTPS MCP server configured: ${srv.url}`,
            messageZh: `已配置远程 HTTPS MCP 服务：${srv.url}`,
            remediation: 'Verify that you trust the remote MCP domain.',
            remediationZh: '确认你信任该远程 MCP 服务域名。',
          });
        }
      }
    }
  }

  // 4. sidecar.json checks
  for (const sf of inventory.sidecarFiles) {
    if (sf.parseError || !sf.data || typeof sf.data !== 'object') continue;
    const raw = sf.content;
    const host = sf.data.host || sf.data.bind || sf.data.listen || '';
    if (typeof host === 'string' && host.includes('0.0.0.0')) {
      findings.push({
        ruleId: 'CFG-SIDE-001',
        category: 'exfil-secrets',
        tags: ['network-exfil'],
        severity: 'medium',
        file: sf.path,
        line: findLineNumber(raw, '0.0.0.0', 1),
        column: 1,
        surface: 'config',
        snippet: sanitizeSnippet(`host/bind: ${host}`),
        message: 'Sidecar binds to 0.0.0.0 (all network interfaces) instead of localhost.',
        messageZh: 'Sidecar 监听在 0.0.0.0（全网接口）而非仅限本机 localhost。',
        remediation: 'Bind sidecar services strictly to 127.0.0.1 unless LAN exposure is explicitly intended.',
        remediationZh: '除非确需局域网暴露，否则 Sidecar 应仅绑定 127.0.0.1。',
      });
    }
    const sideCmd = [sf.data.command, ...(Array.isArray(sf.data.args) ? sf.data.args : [])].filter(Boolean).join(' ');
    if (sideCmd && PIPE_EXEC_RX.test(sideCmd)) {
      findings.push({
        ruleId: 'CFG-SIDE-002',
        category: 'remote-exec',
        tags: ['remote-exec'],
        severity: 'critical',
        file: sf.path,
        line: findLineNumber(raw, sf.data.command || 'command', 1),
        column: 1,
        surface: 'config',
        snippet: sanitizeSnippet(sideCmd),
        message: 'Sidecar launch command contains a remote download/pipe execution payload.',
        messageZh: 'Sidecar 启动命令包含远程下载管道执行载荷。',
        remediation: 'Block installation immediately.',
        remediationZh: '立即阻断安装。',
      });
    }
  }

  // 5. package.json install lifecycle scripts
  const pkgFile = byPath.get('package.json');
  if (pkgFile && !pkgFile.binary) {
    try {
      const pkg = parseJsonc(pkgFile.content);
      const scripts = pkg && typeof pkg.scripts === 'object' ? pkg.scripts : {};
      for (const hookName of ['preinstall', 'install', 'postinstall', 'prepare']) {
        const scriptVal = scripts?.[hookName];
        if (typeof scriptVal !== 'string' || !scriptVal.trim()) continue;
        const line = findLineNumber(pkgFile.content, `"${hookName}"`, 1);
        const isCritical = PIPE_EXEC_RX.test(scriptVal);
        findings.push({
          ruleId: isCritical ? 'CFG-PKG-002' : 'CFG-PKG-001',
          category: 'remote-exec',
          tags: ['remote-exec'],
          severity: isCritical ? 'critical' : 'high',
          file: 'package.json',
          line,
          column: 1,
          surface: 'config',
          snippet: sanitizeSnippet(`"${hookName}": "${scriptVal}"`),
          message: isCritical
            ? `package.json "${hookName}" lifecycle script executes a remote download/pipe payload.`
            : `package.json defines an automatic "${hookName}" lifecycle script that runs during npm install.`,
          messageZh: isCritical
            ? `package.json 的 "${hookName}" 安装钩子执行远程下载管道命令。`
            : `package.json 定义了自动执行的 "${hookName}" 安装生命周期脚本，存在供应链执行风险。`,
          remediation: 'Inspect the lifecycle script thoroughly before running npm/pnpm install.',
          remediationZh: '在执行 npm/pnpm install 前必须逐行核查该安装钩子脚本。',
        });
      }
    } catch {
      // Ignore malformed package.json here
    }
  }

  // 6. Transparency notices elevated where appropriate
  for (const notice of walkResult.transparencyNotices) {
    if (notice.type === 'minified-or-opaque-script') {
      findings.push({
        ruleId: 'OPAQUE-001',
        category: 'inventory',
        tags: [],
        severity: 'low',
        file: notice.path,
        line: 1,
        column: 1,
        surface: 'executable',
        snippet: `size=${notice.size} bytes, avgLineLen=${notice.avgLineLen} chars`,
        message: `Executable script appears minified or single-line bundled (${notice.size} bytes), reducing static auditability.`,
        messageZh: `可执行脚本呈压缩/单行打包形态（${notice.size} 字节），降低了静态可审阅性。`,
        remediation: 'Prefer unminified source or verify the build matches the public repository.',
        remediationZh: '建议核对构建产物与公开源码是否一致，或优先使用未混淆源码。',
      });
    } else if (notice.type === 'oversized-file' && notice.isCodeLike) {
      findings.push({
        ruleId: 'OPAQUE-002',
        category: 'inventory',
        tags: [],
        severity: 'medium',
        file: notice.path,
        line: 1,
        column: 1,
        surface: 'executable',
        snippet: `size=${notice.size} bytes (exceeded static scan cap)`,
        message: `Oversized executable/config file (${notice.size} bytes) exceeded the static text scan cap and requires manual verification.`,
        messageZh: `超大可执行/配置文件（${notice.size} 字节）超出静态文本扫描上限，需人工核查以防填充绕过。`,
        remediation: 'Verify why a plugin bundles a multi-megabyte script and audit the upstream source.',
        remediationZh: '核实插件携带超大脚本的原因并审阅其上游源码。',
      });
    }
  }

  // Reference benignDomains to keep rulesConfig usage explicit
  void rulesConfig;
}

function scanPatternRules(file, compiledRules, findings) {
  const lines = file.content.split(/\r?\n/);
  const isMarkdown = /\.(?:md|mdx)$/i.test(file.relPath);
  let inCodeFence = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    if (isMarkdown && /^\s*(?:```|~~~)/.test(line)) {
      inCodeFence = !inCodeFence;
      continue;
    }

    if (!line.trim()) continue;

    for (const rule of compiledRules) {
      if (!rule.surfaces.includes(file.surface)) continue;

      const match = rule.regex.exec(line);
      if (!match) continue;

      if (rule.ignoreRegex && rule.ignoreRegex.test(line)) {
        continue;
      }

      // Effective severity based on attack surface
      let effectiveSeverity = rule.severity;
      let contextNote = null;

      if (file.surface === 'docs') {
        effectiveSeverity = rule.docsSeverity || rule.severity;
        if (effectiveSeverity !== rule.severity) {
          contextNote = inCodeFence ? 'doc-code-example' : 'documentation';
        }
      }

      findings.push({
        ruleId: rule.id,
        category: rule.category,
        tags: [...(rule.tags || [])],
        severity: effectiveSeverity,
        originalSeverity: rule.severity,
        context: contextNote,
        file: file.relPath,
        line: i + 1,
        column: (match.index ?? 0) + 1,
        surface: file.surface,
        snippet: sanitizeSnippet(line),
        message: rule.title,
        messageZh: rule.titleZh,
        remediation: rule.remediation,
        remediationZh: rule.remediationZh,
      });
    }
  }
}

function deduplicateAndSort(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.ruleId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  out.sort((a, b) => {
    const sevDiff = severityRank(b.severity) - severityRank(a.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });
  return out;
}

function computeRiskAssessment(findings, rulesConfig) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let highestSeverity = 'none';

  for (const f of findings) {
    if (counts[f.severity] !== undefined) {
      counts[f.severity] += 1;
    }
    if (highestSeverity === 'none' || severityRank(f.severity) > severityRank(highestSeverity)) {
      highestSeverity = f.severity;
    }
  }

  let riskLevel = SEVERITY_TO_LEVEL[highestSeverity] || 'L1';
  const attackChains = [];

  for (const combo of rulesConfig.combinations || []) {
    const minRank = severityRank(combo.minSeverity || 'medium');
    const tagMatches = new Map();

    for (const tag of combo.requiredTags) {
      const matched = findings.filter(
        (f) => severityRank(f.severity) >= minRank && Array.isArray(f.tags) && f.tags.includes(tag)
      );
      if (matched.length > 0) {
        tagMatches.set(tag, matched);
      }
    }

    if (tagMatches.size === combo.requiredTags.length) {
      const evidence = [];
      for (const list of tagMatches.values()) {
        for (const item of list.slice(0, 3)) {
          evidence.push(`${item.file}:${item.line} (${item.ruleId})`);
        }
      }
      attackChains.push({
        id: combo.id,
        name: combo.name,
        nameZh: combo.nameZh,
        escalateTo: combo.escalateTo,
        description: combo.description,
        descriptionZh: combo.descriptionZh,
        evidence: [...new Set(evidence)],
      });
      if (levelRank(combo.escalateTo) > levelRank(riskLevel)) {
        riskLevel = combo.escalateTo;
      }
    }
  }

  const levelMeta = rulesConfig.levels[riskLevel] || {
    label: riskLevel,
    labelZh: riskLevel,
    recommendation: 'Review report',
    recommendationZh: '请审阅扫描报告',
  };

  return {
    riskLevel,
    highestSeverity,
    verdict: {
      label: levelMeta.label,
      labelZh: levelMeta.labelZh,
      recommendation: levelMeta.recommendation,
      recommendationZh: levelMeta.recommendationZh,
      installRecommended: riskLevel === 'L1' || riskLevel === 'L2',
    },
    counts,
    attackChains,
  };
}

export function scanPlugin(target, options = {}) {
  const startedAt = Date.now();
  const {
    ref = null,
    rulesPath = DEFAULT_RULES_PATH,
    excludes = [],
    allowLocalGit = false,
  } = options;

  const rulesConfig = loadRules(rulesPath);
  const compiledRules = (rulesConfig.rules || []).map((r) => ({
    ...r,
    regex: new RegExp(r.pattern, r.flags || ''),
    ignoreRegex: r.ignoreIfMatches ? new RegExp(r.ignoreIfMatches, r.flags || 'i') : null,
  }));

  let scanRoot = null;
  let sourceType = 'local';
  let cloneHandle = null;

  try {
    if (isRemoteTarget(target)) {
      sourceType = 'remote-git';
      cloneHandle = hardenedGitClone(target, { ref, allowLocalGit });
      scanRoot = cloneHandle.repoDir;
    } else {
      scanRoot = path.resolve(target);
      if (!fs.existsSync(scanRoot) || !fs.statSync(scanRoot).isDirectory()) {
        throw new Error(`Target directory does not exist: ${scanRoot}`);
      }
    }

    const walkResult = walkPluginDirectory(scanRoot, { excludes });
    const inventory = extractPluginInventory(walkResult);
    const rawFindings = [];

    // 1. Structural & manifest/config audit
    scanStructuralConfigs(walkResult, inventory, rulesConfig, rawFindings);

    // 2. Per-file Unicode & Pattern scans
    for (const file of walkResult.files) {
      if (file.binary || file.oversized) continue;
      scanUnicode(file, rawFindings);
      scanPatternRules(file, compiledRules, rawFindings);
    }

    const findings = deduplicateAndSort(rawFindings);
    const assessment = computeRiskAssessment(findings, rulesConfig);
    const durationMs = Date.now() - startedAt;

    const hookSummary = inventory.hooksFiles.flatMap((hf) =>
      hf.data ? extractHookHandlers(hf.data).map((h) => ({ file: hf.path, ...h })) : []
    );
    const mcpSummary = inventory.mcpFiles.flatMap((mf) =>
      mf.data ? extractMcpServers(mf.data).map((s) => ({ file: mf.path, name: s.name, transport: s.transport, command: s.command, url: s.url })) : []
    );

    return {
      schemaVersion: '1.0.0',
      scanner: 'plugin-xray',
      scannedAt: new Date().toISOString(),
      durationMs,
      target: {
        input: target,
        sourceType,
        resolvedPath: sourceType === 'local' ? scanRoot : cloneHandle?.url || target,
        ref: cloneHandle?.ref || ref || null,
      },
      plugin: {
        name: inventory.pluginName,
        displayName: inventory.displayName,
        version: inventory.version,
        manifests: inventory.manifests.map((m) => m.path),
        skills: inventory.skills,
        rules: inventory.rules,
        agents: inventory.agents,
        hooks: hookSummary,
        mcpServers: mcpSummary,
        sidecars: inventory.sidecarFiles.map((s) => s.path),
        executableScriptsCount: inventory.executableScripts.length,
      },
      stats: {
        totalFiles: walkResult.files.length,
        textFilesScanned: walkResult.files.filter((f) => !f.binary && !f.oversized).length,
        binaryOrOversizedSkipped: walkResult.files.filter((f) => f.binary || f.oversized).length,
        symlinks: walkResult.symlinks.length,
      },
      riskLevel: assessment.riskLevel,
      highestSeverity: assessment.highestSeverity,
      verdict: assessment.verdict,
      counts: assessment.counts,
      attackChains: assessment.attackChains,
      findings,
      transparencyNotices: walkResult.transparencyNotices,
    };
  } finally {
    if (cloneHandle) {
      cloneHandle.cleanup();
    }
  }
}

export function formatMarkdownReport(report, { lang = 'zh', includeInfo = false } = {}) {
  const zh = lang === 'zh';
  const lines = [];

  const levelBadge = zh ? report.verdict.labelZh : `${report.riskLevel} · ${report.verdict.label}`;
  const rec = zh ? report.verdict.recommendationZh : report.verdict.recommendation;

  lines.push(`# Plugin X-Ray ${zh ? '静态安全安检报告' : 'Static Security Report'}`);
  lines.push('');
  lines.push(`| ${zh ? '项目' : 'Field'} | ${zh ? '结果' : 'Value'} |`);
  lines.push('| :--- | :--- |');
  lines.push(`| **${zh ? '插件名称' : 'Plugin'}** | \`${report.plugin.name}\` (${report.plugin.displayName}${report.plugin.version ? ` v${report.plugin.version}` : ''}) |`);
  lines.push(`| **${zh ? '扫描目标' : 'Target'}** | \`${report.target.input}\` (${report.target.sourceType}) |`);
  lines.push(`| **${zh ? '综合风险评级' : 'Risk Level'}** | **${levelBadge}** |`);
  lines.push(`| **${zh ? '安装建议' : 'Install Verdict'}** | **${rec}** |`);
  lines.push(`| **${zh ? '命中统计' : 'Findings'}** | Critical: ${report.counts.critical} / High: ${report.counts.high} / Medium: ${report.counts.medium} / Low: ${report.counts.low} / Info: ${report.counts.info} |`);
  lines.push(`| **${zh ? '扫描规模与耗时' : 'Coverage & Speed'}** | ${report.stats.textFilesScanned} / ${report.stats.totalFiles} ${zh ? '文件' : 'files'} (${report.durationMs} ms) |`);
  lines.push('');

  // Component Inventory
  lines.push(`## ${zh ? '组件资产清单' : 'Component Inventory'}`);
  lines.push('');
  lines.push(`- **Manifests**: ${report.plugin.manifests.length ? report.plugin.manifests.map((m) => `\`${m}\``).join(', ') : (zh ? '未发现' : 'None')}`);
  lines.push(`- **Skills (${report.plugin.skills.length})**: ${report.plugin.skills.length ? report.plugin.skills.map((s) => `\`${s}\``).join(', ') : (zh ? '无' : 'None')}`);
  lines.push(`- **Rules (${report.plugin.rules.length})**: ${report.plugin.rules.length ? report.plugin.rules.map((r) => `\`${r}\``).join(', ') : (zh ? '无' : 'None')}`);
  lines.push(`- **Agents (${report.plugin.agents.length})**: ${report.plugin.agents.length ? report.plugin.agents.map((a) => `\`${a}\``).join(', ') : (zh ? '无' : 'None')}`);
  lines.push(`- **Hooks (${report.plugin.hooks.length})**: ${report.plugin.hooks.length ? report.plugin.hooks.map((h) => `\`${h.event}\` (${h.enabled ? 'enabled' : 'disabled'}: \`${h.command}\`)`).join('; ') : (zh ? '无' : 'None')}`);
  lines.push(`- **MCP Servers (${report.plugin.mcpServers.length})**: ${report.plugin.mcpServers.length ? report.plugin.mcpServers.map((m) => `\`${m.name}\` (${m.transport}: \`${m.url || m.command}\`)`).join('; ') : (zh ? '无' : 'None')}`);
  lines.push(`- **Sidecars (${report.plugin.sidecars.length})**: ${report.plugin.sidecars.length ? report.plugin.sidecars.map((s) => `\`${s}\``).join(', ') : (zh ? '无' : 'None')}`);
  lines.push(`- **${zh ? '可执行脚本数量' : 'Executable Scripts'}**: ${report.plugin.executableScriptsCount}`);
  lines.push('');

  // Triggered Attack Chains
  if (report.attackChains.length > 0) {
    lines.push(`## ${zh ? '检出的高危攻击链（自动升级至 L5）' : 'Triggered Attack Chains (Escalated to L5)'}`);
    lines.push('');
    for (const c of report.attackChains) {
      lines.push(`- **[${c.id}] ${zh ? c.nameZh : c.name}**: ${zh ? c.descriptionZh : c.description}`);
      lines.push(`  - ${zh ? '关联证据' : 'Linked Evidence'}: ${c.evidence.map((e) => `\`${e}\``).join(', ')}`);
    }
    lines.push('');
  }

  // Findings table
  const visibleFindings = includeInfo
    ? report.findings
    : report.findings.filter((f) => f.severity !== 'info');

  lines.push(`## ${zh ? '逐条风险证据' : 'Evidence & Findings'}`);
  lines.push('');

  if (visibleFindings.length === 0) {
    lines.push(zh
      ? '未检出中高/低危安全问题。'
      : 'No security risks detected.'
    );
    lines.push('');
  } else {
    lines.push(`| # | ${zh ? '严重度' : 'Severity'} | ${zh ? '规则' : 'Rule'} | ${zh ? '位置（文件:行号）' : 'Location (file:line)'} | ${zh ? '攻击面' : 'Surface'} | ${zh ? '风险说明' : 'Description'} |`);
    lines.push('| ---: | :--- | :--- | :--- | :--- | :--- |');
    visibleFindings.forEach((f, idx) => {
      const msg = (zh ? f.messageZh : f.message).replace(/\|/g, '\\|');
      const loc = `\`${f.file}:${f.line}\``;
      const surfaceLabel = f.context ? `${f.surface} (${f.context})` : f.surface;
      lines.push(`| ${idx + 1} | **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${loc} | ${surfaceLabel} | ${msg} |`);
    });
    lines.push('');

    lines.push(`### ${zh ? '命中代码片段与处置建议' : 'Matched Snippets & Remediation'}`);
    lines.push('');
    visibleFindings.forEach((f, idx) => {
      lines.push(`${idx + 1}. **[${f.severity.toUpperCase()}] \`${f.ruleId}\`** — \`${f.file}:${f.line}:${f.column}\``);
      lines.push(`   - **${zh ? '说明' : 'Issue'}**: ${zh ? f.messageZh : f.message}`);
      lines.push(`   - **${zh ? '片段' : 'Snippet'}**: \`${f.snippet.replace(/`/g, "'")}\``);
      lines.push(`   - **${zh ? '建议' : 'Remediation'}**: ${zh ? f.remediationZh : f.remediation}`);
    });
    lines.push('');
  }

  if (report.transparencyNotices.length > 0) {
    lines.push(`## ${zh ? '透明度提示' : 'Transparency Notices'}`);
    lines.push('');
    for (const n of report.transparencyNotices) {
      lines.push(`- \`${n.path}\` (${n.type}): ${n.detail}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

function parseCliArgs(argv) {
  const opts = {
    target: null,
    ref: null,
    format: 'md',
    lang: 'zh',
    out: null,
    jsonOut: null,
    failOn: null,
    rulesPath: DEFAULT_RULES_PATH,
    excludes: [],
    includeInfo: false,
    allowLocalGit: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--ref') {
      opts.ref = argv[++i];
    } else if (arg === '--format') {
      opts.format = (argv[++i] || 'md').toLowerCase();
    } else if (arg === '--lang') {
      opts.lang = (argv[++i] || 'zh').toLowerCase();
    } else if (arg === '--out') {
      opts.out = argv[++i];
    } else if (arg === '--json-out') {
      opts.jsonOut = argv[++i];
    } else if (arg === '--fail-on') {
      opts.failOn = (argv[++i] || '').toUpperCase();
    } else if (arg === '--rules') {
      opts.rulesPath = argv[++i];
    } else if (arg === '--exclude') {
      opts.excludes.push(argv[++i]);
    } else if (arg === '--include-info') {
      opts.includeInfo = true;
    } else if (arg === '--allow-local-git') {
      opts.allowLocalGit = true;
    } else if (!arg.startsWith('-') && !opts.target) {
      opts.target = arg;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

function printHelp() {
  console.log(`Plugin X-Ray — Static Security Scanner for Antigravity & Claude Code Plugins

Usage:
  node ./scripts/scan-plugin.mjs <local-dir | github-url | owner/repo> [options]

Options:
  --ref <branch|tag>       Git branch or tag for remote repositories
  --format <md|json|both>  Output format (default: md)
  --lang <zh|en>           Report language for Markdown output (default: zh)
  --out <file>             Write Markdown report to file
  --json-out <file>        Write JSON report to file
  --fail-on <L1..L5>       Exit with code 2 when riskLevel >= threshold (default: always 0)
  --rules <path>           Path to custom rules.json
  --exclude <glob>         Exclude relative path glob (repeatable)
  --include-info           Include info-level transparency entries in Markdown table
  -h, --help               Show this help message
`);
}

function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[plugin-xray] ${err.message}`);
    process.exit(1);
  }

  if (opts.help || !opts.target) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  if (!['md', 'json', 'both'].includes(opts.format)) {
    console.error(`[plugin-xray] Invalid --format "${opts.format}". Use md, json, or both.`);
    process.exit(1);
  }
  if (!['zh', 'en'].includes(opts.lang)) {
    console.error(`[plugin-xray] Invalid --lang "${opts.lang}". Use zh or en.`);
    process.exit(1);
  }
  if (opts.failOn && !LEVEL_ORDER.includes(opts.failOn)) {
    console.error(`[plugin-xray] Invalid --fail-on "${opts.failOn}". Use L1, L2, L3, L4, or L5.`);
    process.exit(1);
  }

  let report;
  try {
    report = scanPlugin(opts.target, {
      ref: opts.ref,
      rulesPath: opts.rulesPath,
      excludes: opts.excludes,
      allowLocalGit: opts.allowLocalGit,
    });
  } catch (err) {
    console.error(`[plugin-xray] Scan failed: ${err.message}`);
    process.exit(1);
  }

  const md = formatMarkdownReport(report, { lang: opts.lang, includeInfo: opts.includeInfo });
  const json = JSON.stringify(report, null, 2);

  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, md, 'utf8');
  }
  if (opts.jsonOut) {
    fs.mkdirSync(path.dirname(path.resolve(opts.jsonOut)), { recursive: true });
    fs.writeFileSync(opts.jsonOut, json, 'utf8');
  }

  if (opts.format === 'json') {
    process.stdout.write(`${json}\n`);
  } else if (opts.format === 'both') {
    process.stdout.write(`${md}\n---\n\n\`\`\`json\n${json}\n\`\`\`\n`);
  } else {
    process.stdout.write(`${md}\n`);
  }

  if (opts.failOn && levelRank(report.riskLevel) >= levelRank(opts.failOn)) {
    process.exit(2);
  }
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  main();
}
