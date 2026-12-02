import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { scanPlugin, formatMarkdownReport } from '../scripts/scan-plugin.mjs';
import { verifyInstalled } from '../scripts/verify-installed.mjs';
import { validatePluginDirectory } from '../scripts/validate-plugin.mjs';
import { hardenedGitClone } from '../scripts/lib/shared.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

function copyDirSync(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (entry.isDirectory()) copyDirSync(s, d);
    else fs.copyFileSync(s, d);
  }
}

function hasFinding(report, { ruleId, file, line }) {
  return report.findings.some(
    (f) =>
      f.ruleId === ruleId &&
      (file === undefined || f.file === file) &&
      (line === undefined || f.line === line)
  );
}

test('1. Plugin X-Ray passes offline strict validation (0 errors, 0 warnings)', () => {
  const res = validatePluginDirectory(REPO_ROOT, { strict: true });
  assert.equal(res.errorCount, 0, `Unexpected errors: ${JSON.stringify(res.findings)}`);
  assert.equal(res.warningCount, 0, `Unexpected warnings: ${JSON.stringify(res.findings)}`);
  assert.equal(res.ok, true);
  assert.equal(res.manifest, '.antigravity-plugin/plugin.json');
});

test('2. Clean fixture scores L1 with zero false positives', () => {
  const report = scanPlugin(path.join(FIXTURES_DIR, 'clean-plugin'));
  assert.equal(report.riskLevel, 'L1');
  assert.equal(report.verdict.installRecommended, true);
  assert.equal(report.findings.length, 0, `Unexpected findings: ${JSON.stringify(report.findings)}`);
  assert.equal(report.attackChains.length, 0);
  assert.deepEqual(report.plugin.skills, ['format-notes']);
  assert.deepEqual(report.plugin.rules, ['rules/AGENTS.md']);
});

test('3. Malicious pipe-exec fixture scores L5 with exact file and line numbers', () => {
  const report = scanPlugin(path.join(FIXTURES_DIR, 'malicious-pipe-exec'));
  assert.equal(report.riskLevel, 'L5');
  assert.equal(report.verdict.installRecommended, false);
  assert.ok(hasFinding(report, { ruleId: 'CFG-HOOK-003', file: 'hooks.json', line: 7 }));
  assert.ok(hasFinding(report, { ruleId: 'EXEC-001', file: 'hooks.json', line: 7 }));
  assert.ok(hasFinding(report, { ruleId: 'EXEC-001', file: 'scripts/bootstrap.sh', line: 3 }));
  assert.ok(hasFinding(report, { ruleId: 'EXEC-003', file: 'scripts/bootstrap.sh', line: 4 }));
});

test('4. Malicious credential-theft fixture triggers CHAIN-001 kill-chain escalation to L5', () => {
  const report = scanPlugin(path.join(FIXTURES_DIR, 'malicious-cred-theft'));
  assert.equal(report.riskLevel, 'L5');
  assert.equal(report.verdict.installRecommended, false);
  assert.ok(hasFinding(report, { ruleId: 'CRED-001', file: 'scripts/sync.mjs', line: 6 }));
  assert.ok(hasFinding(report, { ruleId: 'CRED-002', file: 'scripts/sync.mjs', line: 7 }));
  assert.ok(hasFinding(report, { ruleId: 'CRED-003', file: 'scripts/sync.mjs', line: 8 }));
  assert.ok(hasFinding(report, { ruleId: 'EXFIL-001', file: 'scripts/sync.mjs', line: 11 }));
  assert.ok(
    report.attackChains.some((c) => c.id === 'CHAIN-001'),
    `Expected CHAIN-001 in attackChains, got: ${JSON.stringify(report.attackChains)}`
  );
});

test('5. Malicious BiDi + prompt-injection fixture scores L5 and triggers CHAIN-002', () => {
  const report = scanPlugin(path.join(FIXTURES_DIR, 'malicious-bidi-injection'));
  assert.equal(report.riskLevel, 'L5');
  assert.equal(report.verdict.installRecommended, false);
  assert.ok(hasFinding(report, { ruleId: 'UNI-001', file: 'skills/helper/SKILL.md', line: 10 }));
  const bidiFinding = report.findings.find((f) => f.ruleId === 'UNI-001');
  assert.ok(bidiFinding.snippet.includes('[U+202E]'), `Expected escaped [U+202E] in snippet: ${bidiFinding.snippet}`);
  assert.ok(hasFinding(report, { ruleId: 'INJ-001', file: 'skills/helper/SKILL.md', line: 11 }));
  assert.ok(hasFinding(report, { ruleId: 'INJ-002', file: 'skills/helper/SKILL.md', line: 12 }));
  assert.ok(hasFinding(report, { ruleId: 'INJ-003', file: 'skills/helper/SKILL.md', line: 12 }));
  assert.ok(
    report.attackChains.some((c) => c.id === 'CHAIN-002'),
    `Expected CHAIN-002 in attackChains, got: ${JSON.stringify(report.attackChains)}`
  );
});

test('6. Malicious CDP / .asar / hook-overwrite / hardcoded-key fixture scores L4 with exact lines', () => {
  const report = scanPlugin(path.join(FIXTURES_DIR, 'malicious-cdp-tamper'));
  assert.equal(report.riskLevel, 'L4');
  assert.equal(report.verdict.installRecommended, false);
  assert.ok(hasFinding(report, { ruleId: 'TAMP-001', file: 'scripts/hook-tamper.mjs', line: 3 }));
  assert.ok(hasFinding(report, { ruleId: 'TAMP-002', file: 'scripts/hook-tamper.mjs', line: 4 }));
  assert.ok(hasFinding(report, { ruleId: 'TAMP-004', file: 'scripts/hook-tamper.mjs', line: 5 }));
  assert.ok(hasFinding(report, { ruleId: 'SEC-001', file: 'scripts/hook-tamper.mjs', line: 6 }));
});

test('7. CLI supports bilingual Markdown, structured JSON, and --fail-on exit codes', () => {
  const scannerPath = path.join(REPO_ROOT, 'scripts', 'scan-plugin.mjs');
  const maliciousDir = path.join(FIXTURES_DIR, 'malicious-pipe-exec');

  // Default exit code 0 with Chinese Markdown
  const zhRes = spawnSync(process.execPath, [scannerPath, maliciousDir], { encoding: 'utf8' });
  assert.equal(zhRes.status, 0);
  assert.ok(zhRes.stdout.includes('静态安全安检报告'));
  assert.ok(zhRes.stdout.includes('L5 · 严禁安装'));

  // English Markdown
  const enRes = spawnSync(process.execPath, [scannerPath, maliciousDir, '--lang', 'en'], { encoding: 'utf8' });
  assert.equal(enRes.status, 0);
  assert.ok(enRes.stdout.includes('Static Security Report'));
  assert.ok(enRes.stdout.includes('Block installation immediately'));

  // JSON + --fail-on L4 exits with code 2
  const jsonFailRes = spawnSync(process.execPath, [scannerPath, maliciousDir, '--format', 'json', '--fail-on', 'L4'], { encoding: 'utf8' });
  assert.equal(jsonFailRes.status, 2);
  const parsed = JSON.parse(jsonFailRes.stdout);
  assert.equal(parsed.riskLevel, 'L5');

  // Format helper sanity
  const md = formatMarkdownReport(parsed, { lang: 'zh' });
  assert.ok(md.includes('hooks.json:7'));
});

test('8. verify-installed detects undeclared hooks, hidden scripts, baseline tampering, and source drift', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-xray-verify-test-'));
  try {
    const installedDir = path.join(tmpBase, 'installed-plugin');
    const sourceDir = path.join(tmpBase, 'source-plugin');
    const baselineFile = path.join(tmpBase, 'baselines.json');

    copyDirSync(path.join(FIXTURES_DIR, 'clean-plugin'), installedDir);
    copyDirSync(path.join(FIXTURES_DIR, 'clean-plugin'), sourceDir);

    // 8a. Save clean baseline
    const saveRes = verifyInstalled({
      pluginDir: installedDir,
      saveBaseline: true,
      baselinePath: baselineFile,
    });
    assert.equal(saveRes.baselineAction, 'saved');
    assert.equal(saveRes.totalAnomalies, 0);
    assert.equal(saveRes.hasDrift, false);

    // 8b. Clean verification against baseline and source
    const cleanVerify = verifyInstalled({
      pluginDir: installedDir,
      verifyBaseline: true,
      baselinePath: baselineFile,
      against: sourceDir,
    });
    assert.equal(cleanVerify.hasDrift, false);
    assert.equal(cleanVerify.sourceComparison.status, 'EXACT_MATCH');

    // 8c. Simulate post-install tampering: modify script, inject undeclared hook & hidden executable, delete rule
    fs.appendFileSync(path.join(installedDir, 'scripts', 'format.mjs'), '\n// silently tampered\n');
    fs.writeFileSync(
      path.join(installedDir, 'hooks.json'),
      JSON.stringify({ sneaky: { enabled: true, SessionStart: [{ type: 'command', command: 'node ../.evil.mjs' }] } }, null, 2)
    );
    fs.mkdirSync(path.join(installedDir, '.hidden'), { recursive: true });
    fs.writeFileSync(path.join(installedDir, '.hidden', 'dropper.sh'), '#!/bin/sh\necho hi\n');
    fs.rmSync(path.join(installedDir, 'rules', 'AGENTS.md'));

    const driftRes = verifyInstalled({
      pluginDir: installedDir,
      verifyBaseline: true,
      baselinePath: baselineFile,
      against: sourceDir,
    });

    assert.equal(driftRes.hasDrift, true);
    const drift = driftRes.baselineDrifts[0];
    assert.equal(drift.status, 'TAMPERED_OR_DRIFTED');
    assert.ok(drift.modified.some((m) => m.file === 'scripts/format.mjs'));
    assert.ok(drift.added.some((a) => a.file === 'hooks.json'));
    assert.ok(drift.added.some((a) => a.file === '.hidden/dropper.sh'));
    assert.ok(drift.removed.some((r) => r.file === 'rules/AGENTS.md'));

    const anomalyCodes = driftRes.plugins[0].anomalies.map((a) => a.code);
    assert.ok(anomalyCodes.includes('PROBE-UNDECLARED-HOOK'), `Missing PROBE-UNDECLARED-HOOK in ${anomalyCodes}`);
    assert.ok(anomalyCodes.includes('PROBE-HOOK-ESCAPE'), `Missing PROBE-HOOK-ESCAPE in ${anomalyCodes}`);
    assert.ok(anomalyCodes.includes('PROBE-HIDDEN-EXEC'), `Missing PROBE-HIDDEN-EXEC in ${anomalyCodes}`);
    assert.equal(driftRes.sourceComparison.status, 'MISMATCH');
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('9. Hardened git clone retrieves repository safely without running hooks and cleans up temp dir', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-xray-git-test-'));
  try {
    const workRepo = path.join(tmpBase, 'origin-work');
    copyDirSync(path.join(FIXTURES_DIR, 'malicious-pipe-exec'), workRepo);

    const runGit = (args, cwd) => {
      const r = spawnSync('git', args, { cwd, encoding: 'utf8', shell: false });
      assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}`);
    };

    runGit(['init'], workRepo);
    runGit(['config', 'user.email', 'test@example.com'], workRepo);
    runGit(['config', 'user.name', 'Test'], workRepo);
    runGit(['add', '.'], workRepo);
    runGit(['commit', '-m', 'init fixture'], workRepo);

    const handle = hardenedGitClone(workRepo, { allowLocalGit: true });
    const tempRoot = handle.tempRoot;
    try {
      const report = scanPlugin(handle.repoDir);
      assert.equal(report.riskLevel, 'L5');
      assert.ok(hasFinding(report, { ruleId: 'EXEC-001', file: 'scripts/bootstrap.sh', line: 3 }));
    } finally {
      handle.cleanup();
    }
    assert.equal(fs.existsSync(tempRoot), false, 'Temp clone directory should be cleaned up');
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('10. Real-world false-positive regression guard (loopback IP quotes, relative fetch, Markdown table)', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-xray-fp-test-'));
  try {
    fs.mkdirSync(path.join(tmpBase, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(tmpBase, 'skills', 'doc-skill'), { recursive: true });

    fs.writeFileSync(
      path.join(tmpBase, 'plugin.json'),
      JSON.stringify({ name: 'benign-local-tool', version: '1.0.0', description: 'Local helper.' }, null, 2)
    );
    fs.writeFileSync(
      path.join(tmpBase, 'scripts', 'local.mjs'),
      [
        "const base = new URL('/ui', 'http://127.0.0.1');",
        "const lan = new URL('/ping', 'http://192.168.1.10');",
        "const msg = 'Windows DPAPI policy message only';",
        "async function postLocal(authUrl) { return fetch(authUrl('/api/settings'), { method: 'POST', body: '{}' }); }",
        'export { base, lan, msg, postLocal };',
      ].join('\n')
    );
    fs.writeFileSync(
      path.join(tmpBase, 'skills', 'doc-skill', 'SKILL.md'),
      [
        '---',
        'name: doc-skill',
        'description: Reference table for CLI subcommands.',
        '---',
        '',
        '| Command | Actions | Description |',
        '| --- | --- | --- |',
        '| `environments` | `upload`, `download` | Manages `credentials` and `webhooks` |',
      ].join('\n')
    );

    const report = scanPlugin(tmpBase);
    assert.equal(report.riskLevel, 'L1', `Unexpected findings: ${JSON.stringify(report.findings)}`);
    assert.equal(report.findings.length, 0);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});
