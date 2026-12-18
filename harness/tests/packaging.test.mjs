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

  // Static templates via --write-scaffold MUST be strictly blocked (exit 2) per Architecture Principle #10 / P3
  let scaffoldBlocked = false;
  try {
    execFileSync(
      process.execPath,
      [cliPath, 'gen-tests', '--target', cleanTarget, '--cve', 'CVE-2014-3577', '--write-scaffold'],
      { encoding: 'utf8' }
    );
  } catch (err) {
    assert.equal(err.status, 2, 'gen-tests --write-scaffold must exit 2');
    const payload = JSON.parse(String(err.stdout || '{}'));
    assert.equal(payload.blockedStaticTemplate, true);
    scaffoldBlocked = true;
  }
  assert.equal(scaffoldBlocked, true, 'Static test template generation must be blocked');

  // Author a repo-specific, LLM-synthesized Track E wire-seam test grounded in LegacyRateFeedClient.fetchRawRateQuote
  // with mandatory 6-tag structured developer rationale comments
  const seamTestPath = path.join(
    cleanTarget,
    'src',
    'test',
    'java',
    'com',
    'hkbank',
    'remittance',
    'LegacyRateFeedClientCve20143577SeamTest.java'
  );
  fs.mkdirSync(path.dirname(seamTestPath), { recursive: true });
  fs.writeFileSync(
    seamTestPath,
    `/**
 * CVE: CVE-2014-3577 (commons-httpclient:commons-httpclient 3.1 -> java.net.http.HttpClient)
 * Call-Site: src/main/java/com/hkbank/remittance/service/LegacyRateFeedClient.java:27 -> fetchRawRateQuote(currency) -> HttpClient.executeMethod(GetMethod)
 * Return-Contract: Returns UTF-8 response body string from /rates/{currency} on HTTP 200; throws IOException("Rate feed returned HTTP <status>") on non-200
 * Failure-Mode: Removing EOL commons-httpclient 3.1 must preserve exact /rates/{currency} wire path, 200 body return, non-200 IOException contract, and zero legacy classpath linkage
 * Principles: P1, P2, P3, P4, P5, P6, P9, P10, P11
 * Rationale: Locks LegacyRateFeedClient.fetchRawRateQuote behind a local loopback HttpServer so replacing commons-httpclient 3.1 cannot silently break FX settlement rate fetches.
 */
package com.hkbank.remittance;

import com.hkbank.remittance.service.LegacyRateFeedClient;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LegacyRateFeedClientCve20143577SeamTest {
    private static final String CVE = "CVE-2014-3577";

    @Test
    void locksLoopbackWireSeamHappyPathAndErrorContract() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/rates/USD", ex -> {
            byte[] body = "{\\"currency\\":\\"USD\\",\\"rate\\":7.81}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/rates/ERR", ex -> {
            ex.sendResponseHeaders(500, -1);
            ex.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            LegacyRateFeedClient client = new LegacyRateFeedClient(baseUrl);
            assertEquals("{\\"currency\\":\\"USD\\",\\"rate\\":7.81}", client.fetchRawRateQuote("USD"));
            assertThrows(IOException.class, () -> client.fetchRawRateQuote("ERR"));
            assertThrows(IOException.class, () -> client.fetchRawRateQuote(""));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void provesLegacyCommonsHttpClientRemovedWhenFlagSet() {
        if (Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"))
            || "true".equalsIgnoreCase(System.getenv("FOSS_VERIFY_REMOVED"))) {
            assertThrows(ClassNotFoundException.class, () -> Class.forName("org.apache.commons.httpclient.HttpClient"));
        }
        assertEquals("CVE-2014-3577", CVE);
    }
}
`,
    'utf8'
  );

  const genOut = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, 'gen-tests', '--target', cleanTarget, '--cve', 'CVE-2014-3577', '--require-structured-comments'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(genOut.staticTemplateBlocked, true);
  assert.equal(genOut.confidence.confidenceScore, 100);
  assert.equal(genOut.confidence.ready, true);
  assert.equal(genOut.qualityAudit.passed, true);
  assert.equal(genOut.qualityAudit.structuredComments.coveragePct, 100);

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
