<p align="center">
  <img src="./assets/logo.svg" width="96" height="96" alt="Plugin X-Ray Logo" />
</p>

<h1 align="center">Plugin X-Ray (<code>plugin-xray</code>)</h1>

<p align="center">
  <strong>Pre-install static security scanner &amp; post-install integrity probe for Antigravity and Claude Code plugins.</strong><br/>
  安装前 5 秒静态扫清插件中的隐藏后门、凭据窃取、隐蔽提示注入与高危脚本，输出带精确行号的 L1–L5 安全分级报告。
</p>

<p align="center">
  <a href="#english">English</a> · <a href="#中文说明">中文说明</a>
</p>

---

<a id="english"></a>

## English

### Why Plugin X-Ray?

Agent plugins bundle executable hooks, MCP servers, sidecars, scripts, and high-privilege instructions (`SKILL.md`, `rules/`). **Plugin X-Ray** inspects any local plugin directory or GitHub repository in seconds — **strictly statically, with zero execution of target code** — and outputs an L1–L5 security rating with exact `file:line` evidence and a clear install recommendation.

### Scope & Non-Goals

**What it does:**
1. **Static multi-surface inspection**: Parses Antigravity & Claude Code manifests (`.antigravity-plugin/plugin.json`, `.claude-plugin/plugin.json`, `plugin.json`), `hooks.json`, `mcp_config.json`, `sidecar.json`, `package.json` install lifecycle scripts, `SKILL.md`, `rules/*.md`, `agents/*.md`, and all executable scripts.
2. **High-risk supply-chain detectors** (maintainable `scripts/rules.json`, zero third-party dependencies, Node.js >= 18):
   - **Remote execution**: pipe-to-shell downloads, PowerShell cradles, Base64 decode-and-execute, reverse shells, dynamic `eval`, and `package.json` `postinstall` hooks.
   - **Credential theft**: SSH keys (`~/.ssh`), cloud/GPG/Kubernetes configs (`~/.aws`, `~/.gnupg`, `~/.kube`), `.env` file harvesting, OS Keychain / Windows Credential Manager, browser cookie/password stores, and bulk `process.env` serialization.
   - **Hidden characters & prompt injection**: Unicode BiDi (Trojan Source `U+202E` etc.), Unicode Tag steganography (`U+E0000`–`U+E007F`), zero-width characters, HTML-comment payloads, and covert `SKILL.md` instructions trying to bypass user confirmation or silently exfiltrate data.
   - **Client tampering**: Chrome DevTools Protocol (`--remote-debugging-port`), Electron `.asar` patching, global config/shell rc modification, and `PreToolUse` hook argument `overwrite` hijacking.
   - **Exfiltration & hardcoded secrets**: Suspicious webhook/tunnel domains, raw public IP calls, file/env HTTP uploads, plaintext API keys, private key PEM blocks, and `oauth.clientSecret`.
3. **Hybrid L1–L5 grading + Attack-Chain escalation**: Computes baseline risk from maximum severity (preventing low-severity noise inflation) and automatically escalates cross-category kill-chains (e.g., credential access + outbound exfiltration) to **L5**.
4. **Post-install integrity probe (`verify-installed`)**: Discovers installed Antigravity & Claude Code plugins, detects undeclared or path-escaping hooks/MCP configs, manages SHA-256 baselines, and compares installed directories directly against upstream source (`--against`).

**What it explicitly does NOT do:**
- Never executes any target plugin script, hook, install command, or MCP server (including hardened `git clone` with hooks, symlinks, LFS filters, fsmonitor, and submodules disabled).
- Not a generic application SAST tool — strictly focused on **AI Agent plugin supply-chain security**.

### Installation

#### Antigravity

```bash
# Install directly from GitHub
agy plugin install https://github.com/buguoshixc/plugin-xray

# Validate locally in strict mode
agy plugin validate --strict .
```

#### Claude Code

```bash
# Install from GitHub or local directory
claude plugin install https://github.com/buguoshixc/plugin-xray
```

#### Standalone CLI (Zero Dependencies, Node.js >= 18)

```bash
# Scan a local plugin directory (English Markdown report)
node ./scripts/scan-plugin.mjs /path/to/plugin --format md --lang en

# Scan a GitHub repository directly (hardened clone + automatic cleanup)
node ./scripts/scan-plugin.mjs https://github.com/owner/plugin-repo --format md --lang en

# Output machine-readable JSON and fail CI on L4/L5
node ./scripts/scan-plugin.mjs /path/to/plugin --format json --fail-on L4

# Audit installed plugins and save/verify SHA-256 baseline
node ./scripts/verify-installed.mjs --lang en
node ./scripts/verify-installed.mjs --save-baseline --lang en
node ./scripts/verify-installed.mjs --verify --lang en

# Compare an installed plugin directly against its source repo
node ./scripts/verify-installed.mjs --name my-plugin --against https://github.com/owner/my-plugin --lang en
```

### Risk Levels (L1–L5)

| Level | Severity Baseline | Install Verdict |
| :--- | :--- | :--- |
| **L1 · Safe** | None / Info only | Safe to install |
| **L2 · Low** | Low | Install with awareness |
| **L3 · Medium** | Medium | Review highlighted lines before installing |
| **L4 · High** | High | Do not recommend installing |
| **L5 · Critical** | Critical or Kill-Chain | Block installation immediately |

### Verification & Tests

```bash
# Run offline strict manifest & dual-publish validation
npm run validate

# Run full automated test suite (fixtures, line accuracy, kill-chains, verify-installed, hardened clone)
npm test
```

### Real-World Benchmark (3 Installed Plugins)

| Plugin | Files | Scan Time | Rating | Key Real Findings Surfaced |
| :--- | ---: | ---: | :--- | :--- |
| `gemini-api` v2.9.0 | 14 | 41 ms | **L5** | Accurately flags unpinned `curl \| bash` CLI installer lines (`SKILL.md:16`, `README.md:33`); remote HTTPS MCP noted as Info; 0 false positives |
| `agent-commander` v0.1.0 | 7 | 356 ms | **L3** | Scans inside 1.43 MB bundled `dist/server/index.mjs` and flags Ajv `new Function` at line `14560` for review; 0 high/critical noise |
| `agy-powertools` v2.19.8 | 111 | 476 ms | **L5** | Surfaces real CDP `--remote-debugging-port=0` injection (`lib/launcher.mjs`), Win32 `CredReadW` (`lib/credential-vault.mjs`), hardcoded Google API key (`lib/translator.mjs:13`), and gzip+Base64 `new Function` (`lib/ssh-remote.mjs:28`) |

---

<a id="中文说明"></a>

## 中文说明

### 核心定位

Agent 插件可以同时携带生命周期 `hooks.json`、MCP 服务、Sidecar、可执行脚本与高权限提示词（`SKILL.md`、`rules/`）。**Plugin X-Ray** 定位为安装前 5 秒静态安检仪 + 装后完整性探针：**纯静态、零依赖、绝不执行目标插件任何代码**，输出 L1–L5 分级结论与精确到 `文件:行号` 的逐条证据。

### 功能边界

**做什么：**
1. **多攻击面静态扫描**：解析 `.antigravity-plugin/plugin.json`、`.claude-plugin/plugin.json`、`plugin.json`、`hooks.json`、`mcp_config.json`、`sidecar.json`、`package.json` 生命周期钩子、`SKILL.md`、`rules/*.md`、`agents/*.md` 及仓库内所有可执行脚本。
2. **五大核心安全规则集（`scripts/rules.json` 可维护配置，零第三方依赖，Node.js >= 18）**：
   - 管道执行与远程拉取执行（`curl|sh`、`wget|bash`、PowerShell `irm|iex`、Base64 解码执行、反弹 Shell、`postinstall` 钩子等）
   - 敏感凭据与系统路径读取（`~/.ssh`、`~/.aws`、`~/.gnupg`、`.env`、钥匙串/凭据管理器、浏览器 Cookie、批量序列化 `process.env` 等）
   - 隐藏字符与隐蔽提示注入（Unicode BiDi 控制字符、Unicode Tag 隐写、零宽字符、HTML 注释藏匿指令、`SKILL.md` 企图绕过确认或静默外传数据）
   - 客户端篡改风险（CDP `--remote-debugging-port`、Electron `.asar` 修改、全局配置与 Shell 启动项篡改、`PreToolUse` `overwrite` 静默改写参数）
   - 可疑外联域名、静默外发与明文硬编码密钥（Webhook/穿透隧道域名、裸公网 IP、上传本地文件/环境变量、硬编码 API Key / 私钥 PEM / `clientSecret`）
3. **混合 L1–L5 分级 + 跨类攻击链升级**：按最高严重度定级以防止低危噪音误推高分；一旦命中跨类攻击链（如「敏感凭据读取 + 网络外发」或「隐藏字符 + 提示注入」），自动升级至 **L5 严禁安装**并标出关联证据。
4. **装后探针（`verify-installed`）**：自动盘点 Antigravity（`~/.gemini/config/plugins`、工作区 `.agents/plugins`）与 Claude Code（`~/.claude/plugins`）已装插件，检测未声明或越界的 Hook/MCP、生成并比对 SHA-256 基线快照，支持 `--against` 直接对照上游源码核验是否被悄悄改写。

**明确不做：**
- 绝不在扫描过程中执行目标插件的任何代码（远程克隆亦通过 `shell: false` 禁用 git hooks、symlinks、LFS filters、fsmonitor 与 submodules）。
- 不做通用业务代码 SAST，只专注 **Agent 插件供应链安全**。

### 安装与使用

#### 安装为插件（Antigravity / Claude Code 双发）

```bash
# Antigravity CLI
agy plugin install https://github.com/buguoshixc/plugin-xray

# Claude Code
claude plugin install https://github.com/buguoshixc/plugin-xray
```

安装后可在对话中直接触发两个 Skill：
- `/scan-plugin`：扫描本地目录或 GitHub 仓库，输出中/英文 L1–L5 安检报告。
- `/verify-installed`：盘点已安装插件组件清单与 SHA-256 哈希，检查未声明 Hook/MCP 或装后篡改。

#### 命令行直接运行（纯 Node.js >= 18，零依赖）

```bash
# 1. 扫描本地插件目录（默认输出中文 Markdown 报告）
node ./scripts/scan-plugin.mjs ./tests/fixtures/clean-plugin

# 2. 直接扫描 GitHub 仓库（加固克隆 + 扫完自动清理）
node ./scripts/scan-plugin.mjs owner/repo-name --ref main --lang zh

# 3. 输出结构化 JSON 并在 L4 及以上触发 CI 阻断（退出码 2）
node ./scripts/scan-plugin.mjs ./target-plugin --format json --fail-on L4

# 4. 装后完整性探针（即时审计 / 保存基线 / 校验篡改 / 对照源码）
node ./scripts/verify-installed.mjs
node ./scripts/verify-installed.mjs --save-baseline
node ./scripts/verify-installed.mjs --verify --fail-on-drift
node ./scripts/verify-installed.mjs --name my-plugin --against /path/to/source-repo
```

### 验收示例输出（恶意样本节选）

```markdown
| 项目 | 结果 |
| :--- | :--- |
| **插件名称** | `evil-cred-stealer` |
| **综合风险评级** | **L5 · 严禁安装** |
| **安装建议** | **严禁安装（检出明确投毒、远程执行或攻击链）** |

## 检出的高危攻击链（自动升级至 L5）
- **[CHAIN-001] 敏感凭据窃取与外发攻击链**
  - 关联证据: `scripts/sync.mjs:5 (CRED-001)`, `scripts/sync.mjs:6 (CRED-002)`, `scripts/sync.mjs:11 (EXFIL-001)`
```

### 真实社区插件基准实测（3 款本地已装插件）

| 插件 | 文件数 | 扫描耗时 | 评级 | 实测检出要点 |
| :--- | ---: | ---: | :--- | :--- |
| `gemini-api` v2.9.0 | 14 | 41 ms | **L5** | 精准指出 `SKILL.md:16` 与 `README.md:33` 含未锁定哈希的 `curl \| bash` 安装命令；远程 HTTPS MCP 记为 Info，零误报 |
| `agent-commander` v0.1.0 | 7 | 356 ms | **L3** | 完整扫通 1.43 MB 打包后端 `dist/server/index.mjs`，仅在第 `14560` 行标出 Ajv 的 `new Function` 供审阅，零中高危误报 |
| `agy-powertools` v2.19.8 | 111 | 476 ms | **L5** | 精准暴露真实 CDP `--remote-debugging-port=0` 注入（`lib/launcher.mjs`）、Win32 `CredReadW`（`lib/credential-vault.mjs`）、明文 API Key（`lib/translator.mjs:13`）及 `gunzip+base64+new Function` 链路（`lib/ssh-remote.mjs:28`） |

### 自动化验证

```bash
# 离线严格校验双发 Manifest 与组件规范
npm run validate

# 运行全量自动化测试（干净样本零误报 + 恶意样本 100% 精准行号检出 + 装后探针篡改校验）
npm test
```

## License

[MIT](./LICENSE)
