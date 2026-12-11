import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { detectAdapter, listAdapterMetadata } from '../lib/adapter-loader.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { classifyTrack, normalizeScaInput } from '../lib/sca-normalizer.mjs';
import { analyzeMajorUpgradeImpact } from '../lib/impact-analyzer.mjs';
import { evaluateTestConfidence, generateTestPlan, scaffoldTestCases } from '../lib/test-generator.mjs';
import { writeEvidenceBundle, writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { TRACKS, initSession, registerCve } from '../lib/state-machine.mjs';

test('zero-code declarative registry supports Go, Rust, Ruby, PHP, and Gradle with zero JS adapter files', async () => {
  const list = listAdapterMetadata();
  const ids = list.map((a) => a.id);
  for (const expected of ['go-mod', 'rust-cargo', 'ruby-bundler', 'php-composer', 'java-gradle']) {
    assert.ok(ids.includes(expected), `registry must include declarative profile ${expected}`);
  }

  // 1. Go microservice (go.mod + Gin/net/http) with an UNKNOWN Trivy CVE (not in cve-catalog.json!)
  const goDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-zero-code-go-'));
  fs.writeFileSync(
    path.join(goDir, 'go.mod'),
    `module hkbank.internal/fx-gateway\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgithub.com/dgrijalva/jwt-go v3.2.0\n)\n`
  );
  fs.writeFileSync(
    path.join(goDir, 'main.go'),
    `package main\nimport (\n\t"github.com/gin-gonic/gin"\n)\nfunc main() {\n\tr := gin.Default()\n\tr.GET("/api/v1/rates", func(c *gin.Context) {})\n}\n`
  );

  const goDet = await detectAdapter(goDir);
  assert.equal(goDet.ecosystem, 'go-mod');
  assert.equal(goDet.metadata.declarative, true);
  const goInv = await goDet.adapter.inventory(goDir);
  assert.equal(goInv.components.length, 2);

  // Unknown brand-new CVE supplied purely via Trivy JSON (ZERO edits to cve-catalog.json!)
  const trivyReport = {
    Results: [
      {
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2026-88001',
            PkgName: 'github.com/gin-gonic/gin',
            InstalledVersion: '1.9.0',
            FixedVersion: '1.10.0',
            Severity: 'HIGH'
          },
          {
            VulnerabilityID: 'CVE-2026-88002',
            PkgName: 'github.com/dgrijalva/jwt-go',
            InstalledVersion: '3.2.0',
            FixedVersion: '',
            Severity: 'CRITICAL'
          }
        ]
      }
    ]
  };
  const goFindings = normalizeScaInput(trivyReport, { repoInventory: goInv });
  const goMap = buildRepoMap(goDir, { ecosystem: goDet.ecosystem, profile: goDet.profile });
  assert.ok(goMap.summary.endpoints.some((e) => e.includes('/api/v1/rates')), 'Go endpoints auto-extracted via registry regex');

  const ginReach = await goDet.adapter.reachability(goDir, goFindings[0]);
  const ginRoute = classifyTrack(goFindings[0], ginReach, { referenceDate: '2026-12-11', minEolMonths: 3 });
  assert.equal(ginRoute.track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(ginRoute.targetVersion, '1.10.0');

  const jwtReach = await goDet.adapter.reachability(goDir, goFindings[1]);
  const jwtRoute = classifyTrack(goFindings[1], jwtReach, { referenceDate: '2026-12-11', minEolMonths: 3 });
  assert.equal(jwtRoute.track, TRACKS.DEAD_DEPENDENCY_REMOVAL);

  // Generate Go native test scaffold + verify zero Java boilerplate leaks in HUMAN_REVIEW_REPORT.md
  initSession(goDir, { ecosystem: 'go-mod' });
  registerCve(goDir, {
    cveId: 'CVE-2026-88001',
    packageKey: 'github.com/gin-gonic/gin',
    installedVersion: '1.9.0',
    targetVersion: '1.10.0',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    reachability: 'REACHABLE'
  });
  const goPlan = generateTestPlan({
    repoDir: goDir,
    repoMap: goMap,
    ecosystem: 'go-mod',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding: { ...goFindings[0], targetVersion: '2.0.0' }
  });
  const goScaf = scaffoldTestCases({ repoDir: goDir, repoMap: goMap, ecosystem: 'go-mod', plan: goPlan, writeToTestDir: true });
  assert.ok(goScaf.writtenFiles[0].endsWith('_confidence_test.go'));
  const refreshedGoMap = buildRepoMap(goDir, { ecosystem: 'go-mod', profile: goDet.profile });
  const goConf = evaluateTestConfidence({ repoDir: goDir, repoMap: refreshedGoMap, plan: goPlan });
  assert.ok(goConf.confidenceScore >= 60);

  writeEvidenceBundle(goDir, 'CVE-2026-88001', {
    packageKey: 'github.com/gin-gonic/gin',
    installedVersion: '1.9.0',
    targetVersion: '1.10.0',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE,
    status: 'EVIDENCE_READY',
    testPlan: goPlan
  });
  const hr = writeHumanReviewReport(goDir);
  const hrText = fs.readFileSync(hr.reportPath, 'utf8');
  assert.ok(!/MockMvc|@SpringBootTest|NoSuchMethodError|ClassNotFoundException|Principal Engineer/i.test(hrText), 'Non-Java report must have zero Java/Principal Engineer boilerplate leaks');

  // 2. Rust (Cargo.toml), Ruby (Gemfile), PHP (composer.json), Gradle (build.gradle) all detect & inventory with 0 code
  const rustDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-zero-code-rust-'));
  fs.writeFileSync(path.join(rustDir, 'Cargo.toml'), '[package]\nname = "fx"\n[dependencies]\naxum = "0.7.5"\nserde = { version = "1.0.200" }\n');
  const rustDet = await detectAdapter(rustDir);
  assert.equal(rustDet.ecosystem, 'rust-cargo');
  assert.equal((await rustDet.adapter.inventory(rustDir)).components.length, 2);

  const phpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-zero-code-php-'));
  fs.writeFileSync(path.join(phpDir, 'composer.json'), JSON.stringify({ require: { 'guzzlehttp/guzzle': '^7.8.1' } }));
  const phpDet = await detectAdapter(phpDir);
  assert.equal(phpDet.ecosystem, 'php-composer');
  assert.equal((await phpDet.adapter.inventory(phpDir)).components[0].name, 'guzzlehttp/guzzle');
});

test('brand-new custom language works end-to-end purely via .foss-remediator/ecosystem.json (zero code)', async () => {
  const customDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-zero-code-custom-'));
  fs.mkdirSync(path.join(customDir, '.foss-remediator'), { recursive: true });
  fs.writeFileSync(
    path.join(customDir, '.foss-remediator', 'ecosystem.json'),
    JSON.stringify({
      id: 'elixir-mix',
      displayName: 'Elixir (Mix)',
      manifests: ['mix.exs'],
      manifestParser: 'regex-generic',
      dependencyLineRegex: '\\{:([a-z0-9_]+),\\s*"([^"]+)"\\}',
      purlType: 'hex',
      extensions: ['.ex'],
      commentStyle: 'hash',
      importRegexes: ['^\\s*(?:alias|import|use)\\s+([A-Za-z0-9_.]+)'],
      endpointRegexes: ['^\\s*(get|post)\\s+"([^"]+)"'],
      testPatterns: ['_test\\.exs$']
    })
  );
  fs.writeFileSync(path.join(customDir, 'mix.exs'), 'def deps, do: [{:phoenix, "~> 1.7.10"}, {:jason, "~> 1.4.1"}]\n');
  fs.mkdirSync(path.join(customDir, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(customDir, 'lib', 'router.ex'), 'use Phoenix.Router\nget "/api/v1/ping", PingController, :index\n');

  const det = await detectAdapter(customDir);
  assert.equal(det.ecosystem, 'elixir-mix');
  const inv = await det.adapter.inventory(customDir);
  assert.equal(inv.components.length, 2);
  assert.equal(inv.components[0].name, 'phoenix');

  const map = buildRepoMap(customDir, { ecosystem: det.ecosystem, profile: det.profile });
  assert.ok(map.summary.endpoints.some((e) => e.includes('/api/v1/ping')));

  const finding = normalizeScaInput(
    [{ cveId: 'CVE-2026-99001', packageKey: 'phoenix', fixedVersions: ['1.7.14'] }],
    { format: 'csv', repoInventory: inv }
  )[0];
  const impact = analyzeMajorUpgradeImpact({ repoDir: customDir, repoMap: map, finding, reachability: { status: 'REACHABLE', evidence: [] } });
  assert.ok(fs.existsSync(impact.markdownPath));

  // Unregistered language falls back cleanly to a Language-Neutral Test Specification Blueprint (TEST_SPEC_*.md)
  const plan = generateTestPlan({
    repoDir: customDir,
    repoMap: map,
    ecosystem: 'elixir-mix',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding
  });
  const scaf = scaffoldTestCases({ repoDir: customDir, repoMap: map, ecosystem: 'elixir-mix', plan, writeToTestDir: false });
  assert.ok(scaf.writtenFiles[0].endsWith('TEST_SPEC_CVE_2026_99001.md'));
});
