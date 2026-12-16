import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const JAVA_EXAMPLE = path.join(ROOT, 'examples', 'java-springboot-remittance');

test('build-packages produces standalone agentskills.io Skill and global OpenCode v2 Plugin with zero repo pollution', () => {
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-packages.mjs')], {
    cwd: ROOT,
    encoding: 'utf8'
  });

  // 1. Verify Pure-Markdown External Skill package (agentskills.io — ZERO proprietary JS/TS harness code!)
  const skillDir = path.join(ROOT, 'packages', 'foss-remediator-skill');
  const coreHarnessDir = path.join(ROOT, 'packages', 'cyber-core-harness');
  const skillMd = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
  assert.match(skillMd, /^---\r?\nname:\s*foss-remediator\r?\ndescription:/);
  assert.ok(fs.existsSync(path.join(skillDir, 'references', 'remediation-tracks-and-eol.md')));
  assert.ok(fs.existsSync(path.join(skillDir, 'references', 'testing-principles-and-confidence.md')));
  assert.ok(fs.existsSync(path.join(skillDir, 'references', 'hkma-governance-and-blast-radius.md')));
  assert.ok(!fs.existsSync(path.join(skillDir, 'scripts')), 'External Markdown skill must NOT bundle private JS harness scripts/');
  assert.ok(fs.existsSync(path.join(coreHarnessDir, 'cli.mjs')), 'Private Cyber Core Harness must expose cli.mjs');
  assert.ok(fs.existsSync(path.join(coreHarnessDir, 'mcp-server.mjs')), 'Private Cyber Core Harness must expose mcp-server.mjs');

  // 2. Verify Global OpenCode v2 Plugin package has rewritten relative vendor imports
  const pluginDir = path.join(ROOT, 'packages', 'opencode-foss-guardrail');
  const pkgJson = JSON.parse(fs.readFileSync(path.join(pluginDir, 'package.json'), 'utf8'));
  assert.equal(pkgJson.name, '@hkbank/opencode-foss-guardrail');
  const bundledPlugin = fs.readFileSync(path.join(pluginDir, 'plugins', 'foss-guardrail.ts'), 'utf8');
  assert.ok(!bundledPlugin.includes('../../harness/'), 'bundled plugin must not reference repo-relative ../../harness/');
  assert.ok(bundledPlugin.includes('../vendor/harness/'), 'bundled plugin must import from ../vendor/harness/');

  // 3. Copy Pure-Markdown Skill + Private Cyber Core Harness + clean Java target to isolated temp dirs
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-pkg-test-'));
  const standaloneSkill = path.join(tmpBase, 'skills', 'foss-remediator');
  const standaloneCore = path.join(tmpBase, 'cyber-core-harness');
  const cleanTarget = path.join(tmpBase, 'clean-java-app');
  const fakeConfigHome = path.join(tmpBase, 'xdg-config');

  fs.cpSync(skillDir, standaloneSkill, { recursive: true });
  fs.cpSync(coreHarnessDir, standaloneCore, { recursive: true });
  fs.cpSync(JAVA_EXAMPLE, cleanTarget, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}target`) && !src.includes(`${path.sep}remediation-reference`)
  });

  // Execute private Cyber Core Harness CLI against cleanTarget with zero files installed in cleanTarget
  const cliPath = path.join(standaloneCore, 'cli.mjs');
  const triageOut = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, 'triage', '--target', cleanTarget, '--csv', path.join(ROOT, 'examples', 'sample-ci-scan-report.csv'), '--skip-maven'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(triageOut.ecosystem, 'java-maven');
  assert.equal(triageOut.triaged.length, 5);

  const genOut = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, 'gen-tests', '--target', cleanTarget, '--cve', 'CVE-2014-3577', '--write-scaffold'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(genOut.confidence.confidenceScore, 100);
  assert.equal(genOut.confidence.ready, true);

  const reviewOut = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, 'review-report', '--target', cleanTarget, '--test-summary', 'Standalone skill smoke check'],
      { encoding: 'utf8' }
    )
  );
  assert.ok(fs.existsSync(reviewOut.reportPath), 'HUMAN_REVIEW_REPORT.md must be written');
  assert.ok(Array.isArray(reviewOut.deepDivePaths) && reviewOut.deepDivePaths.length === 5, 'per-CVE DEEP_DIVE.md reports must be written');
  const reviewMd = fs.readFileSync(reviewOut.reportPath, 'utf8');
  assert.match(reviewMd, /FOSS Vulnerability Remediation — Human Review Report/);
  assert.ok(!/Principal Engineer/i.test(reviewMd), 'generated reports must not contain Principal Engineer wording');
  assert.ok(
    reviewMd.indexOf('## 1. Quick Wins') < reviewMd.indexOf('## 2. Scrutiny Required'),
    'Quick Wins section must appear before Scrutiny Required section'
  );
  assert.match(reviewMd, /How Test Confidence Is Calculated/);
  assert.match(reviewMd, /\[Deep Dive\]\(\.\/CVE-2014-3577\/DEEP_DIVE\.md\)/);
  assert.match(reviewMd, /CVE-2014-3577/);
  assert.match(reviewMd, /Michael Feathers/);

  const deepDivePath = path.join(path.dirname(reviewOut.reportPath), 'CVE-2014-3577', 'DEEP_DIVE.md');
  assert.ok(fs.existsSync(deepDivePath), 'linked per-CVE DEEP_DIVE.md must exist');
  const deepDiveMd = fs.readFileSync(deepDivePath, 'utf8');
  assert.ok(!/Principal Engineer/i.test(deepDiveMd), 'DEEP_DIVE.md must not contain Principal Engineer wording');
  assert.match(deepDiveMd, /Confidence Dimensions & Score Calculation/);
  assert.match(deepDiveMd, /Michael Feathers/);

  // Ensure ZERO .opencode/harness/adapters files were injected into cleanTarget
  assert.ok(!fs.existsSync(path.join(cleanTarget, '.opencode')));
  assert.ok(!fs.existsSync(path.join(cleanTarget, 'harness')));
  assert.ok(!fs.existsSync(path.join(cleanTarget, 'adapters')));

  // 4. Verify install-global.mjs installs both Skill and Global OpenCode v2 Plugin cleanly
  const installOut = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-global.mjs'), '--config-home', fakeConfigHome],
      { encoding: 'utf8' }
    )
  );
  assert.equal(installOut.pluginInstalled, true);
  assert.ok(fs.existsSync(path.join(installOut.installedSkillDir, 'SKILL.md')));
  assert.ok(fs.existsSync(installOut.globalEntryPath), 'global plugins/foss-guardrail.ts entrypoint must exist');
  assert.ok(fs.existsSync(installOut.opencodeJsonPath), 'opencode.json must exist');
});
