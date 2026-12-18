import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as mavenAdapter from '../../adapters/java-maven/adapter.mjs';
import * as npmAdapter from '../../adapters/node-npm/adapter.mjs';
import * as pipAdapter from '../../adapters/python-pip/adapter.mjs';
import { lookupKevAndEpss } from '../lib/advisory-lookup.mjs';
import {
  parseMavenMetadataXml,
  parseNpmRegistryMetadata,
  parsePypiRegistryMetadata,
  queryNexusAvailableVersions,
  reconcileFixWithNexus
} from '../lib/nexus-registry.mjs';
import { checkFrameworkAutoConfigRisk, enhanceReachability } from '../lib/native-reachability.mjs';
import { evaluateSessionCompletion } from '../lib/policy-engine.mjs';
import { acquireRepo } from '../lib/repo-manager.mjs';
import { initSession, recordBuildVerification, registerCve, sealBaselineFiles } from '../lib/state-machine.mjs';
import { writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('Enhancement 1: Transitive dependency overrides work across Maven, npm/pnpm, and Python pip', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trans-'));

  // 1. Maven transitive dependency -> <dependencyManagement> pin
  const mvnDir = path.join(tmpDir, 'mvn-app');
  fs.mkdirSync(mvnDir, { recursive: true });
  fs.writeFileSync(
    path.join(mvnDir, 'pom.xml'),
    `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency></dependencies></project>`,
    'utf8'
  );
  const mvnRes = await mavenAdapter.remediate(mvnDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'org.yaml:snakeyaml',
    targetVersion: '2.2'
  });
  assert.equal(mvnRes.applied, true);
  assert.equal(mvnRes.remediationMode, 'TRANSITIVE_DEPENDENCY_MANAGEMENT');
  const updatedPom = fs.readFileSync(path.join(mvnDir, 'pom.xml'), 'utf8');
  assert.match(updatedPom, /<dependencyManagement>[\s\S]*?<artifactId>snakeyaml<\/artifactId>[\s\S]*?<version>2\.2<\/version>/);

  // 2. npm/pnpm transitive dependency -> overrides + pnpm.overrides
  const npmDir = path.join(tmpDir, 'npm-app');
  fs.mkdirSync(npmDir, { recursive: true });
  fs.writeFileSync(path.join(npmDir, 'package.json'), JSON.stringify({ name: 'ui', dependencies: { react: '18.3.1' } }, null, 2), 'utf8');
  fs.writeFileSync(path.join(npmDir, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n', 'utf8');
  const npmRes = await npmAdapter.remediate(npmDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'semver',
    targetVersion: '7.5.4'
  });
  assert.equal(npmRes.applied, true);
  assert.equal(npmRes.remediationMode, 'TRANSITIVE_NPM_OVERRIDE');
  const updatedPkg = JSON.parse(fs.readFileSync(path.join(npmDir, 'package.json'), 'utf8'));
  assert.equal(updatedPkg.overrides.semver, '7.5.4');
  assert.equal(updatedPkg.pnpm.overrides.semver, '7.5.4');

  // 3. Python transitive dependency -> appended transitive constraint
  const pyDir = path.join(tmpDir, 'py-app');
  fs.mkdirSync(pyDir, { recursive: true });
  fs.writeFileSync(path.join(pyDir, 'requirements.txt'), 'Flask==3.0.0\n', 'utf8');
  const pyRes = await pipAdapter.remediate(pyDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'urllib3',
    targetVersion: '2.2.2'
  });
  assert.equal(pyRes.applied, true);
  assert.equal(pyRes.remediationMode, 'TRANSITIVE_PIP_CONSTRAINT');
  const updatedReq = fs.readFileSync(path.join(pyDir, 'requirements.txt'), 'utf8');
  assert.match(updatedReq, /urllib3>=2\.2\.2/);
});

test('Enhancement 2: Fault-tolerant CISA KEV + FIRST EPSS enrichment and supply-chain release-age cooldown guard', async () => {
  // Live mock returning EPSS & CISA KEV
  const mockFetch = async (url) => {
    if (url.includes('api.first.org')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ data: [{ cve: 'CVE-2024-88888', epss: '0.912', percentile: '0.99' }] })
      };
    }
    if (url.includes('cisa.gov')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2024-88888' }] })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const liveIntel = await lookupKevAndEpss('CVE-2024-88888', {
    allowNetwork: true,
    fetchImpl: mockFetch,
    cache: new Map()
  });
  assert.equal(liveIntel.kev, true);
  assert.equal(liveIntel.kevSource, 'cisa-kev-live');
  assert.equal(liveIntel.epss, 0.912);
  assert.equal(liveIntel.epssSource, 'first.org-epss');

  // Fault-tolerant offline fallback when corporate firewall blocks internet
  const offlineIntel = await lookupKevAndEpss('CVE-2015-7501', {
    catalogEntry: { kev: true, epss: 0.97 },
    allowNetwork: true,
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED corporate proxy');
    }
  });
  assert.equal(offlineIntel.kev, true);
  assert.equal(offlineIntel.epss, 0.97);
  assert.ok(offlineIntel.warnings.length >= 1);

  // Supply-chain cooldown guard: 1.12.0 published 6h ago (<72h), 1.11.0 published 30d ago
  const reconWarn = reconcileFixWithNexus({
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.11.0', '1.12.0'],
    nexusInfo: {
      queried: true,
      availableVersions: ['1.11.0', '1.12.0'],
      quarantinedVersions: [],
      versionTimestamps: {
        '1.11.0': '2026-11-10T00:00:00Z',
        '1.12.0': '2026-12-14T18:00:00Z'
      }
    },
    referenceDate: '2026-12-14',
    minReleaseAgeHours: 72,
    enforceCooldown: true
  });
  assert.equal(reconWarn.supplyChainWarnings.length, 1);
  assert.equal(reconWarn.selectedVersion, '1.11.0', 'enforceCooldown must skip immature <72h version');
});

test('Enhancement 3: Multi-registry fallback parses Artifactory/Maven XML, npm JSON, and PyPI metadata fault-tolerantly', async () => {
  assert.deepEqual(parseMavenMetadataXml('<metadata><versions><version>1.9</version><version>1.12.0</version></versions></metadata>'), ['1.9', '1.12.0']);

  const npmMeta = parseNpmRegistryMetadata({
    versions: { '4.17.20': {}, '4.17.21': {} },
    time: { '4.17.21': '2021-02-20T15:00:00Z' }
  });
  assert.deepEqual(npmMeta.versions, ['4.17.20', '4.17.21']);
  assert.equal(npmMeta.versionTimestamps['4.17.21'], '2021-02-20T15:00:00Z');

  const pypiSimple = parsePypiRegistryMetadata('<a href="Jinja2-3.1.2-py3-none-any.whl"></a><a href="Jinja2-3.1.6-py3-none-any.whl"></a>');
  assert.deepEqual(pypiSimple.versions, ['3.1.2', '3.1.6']);

  // Simulate Artifactory mirror where Nexus REST v1 returns 404, falling back automatically to maven-metadata.xml
  const artifactoryFetch = async (url) => {
    if (url.includes('/service/rest/v1/search')) return { ok: false, status: 404, text: async () => '' };
    if (url.endsWith('maven-metadata.xml')) {
      return {
        ok: true,
        status: 200,
        text: async () => '<metadata><versioning><versions><version>1.10.0</version><version>1.12.0</version></versions></versioning></metadata>'
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const res = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrl: 'https://artifactory.hkbank.internal/maven-central',
    fetchImpl: artifactoryFetch
  });
  assert.equal(res.queried, true);
  assert.equal(res.source, 'maven-metadata-xml');
  assert.deepEqual(res.availableVersions, ['1.10.0', '1.12.0']);
});

test('Enhancement 4: Framework auto-config guard prevents false OpenVEX and native reachability degrades cleanly when tools are missing', () => {
  const fw = checkFrameworkAutoConfigRisk({
    ecosystem: 'java-maven',
    finding: { cveId: 'CVE-2020-36518', packageKey: 'com.fasterxml.jackson.core:jackson-databind' },
    inventory: {
      components: [
        { group: 'org.springframework.boot', name: 'spring-boot-starter-web', version: '3.2.0' },
        { group: 'com.fasterxml.jackson.core', name: 'jackson-databind', version: '2.12.5' }
      ]
    }
  });
  assert.equal(fw.autoConfigured, true);

  const enhanced = enhanceReachability({
    repoDir: ROOT,
    ecosystem: 'java-maven',
    finding: { cveId: 'CVE-2020-36518', packageKey: 'com.fasterxml.jackson.core:jackson-databind' },
    baseReachability: { status: 'UNREACHABLE', confidence: 0.9, packageReferenceCount: 0 },
    inventory: {
      components: [{ group: 'org.springframework.boot', name: 'spring-boot-starter-web', version: '3.2.0' }]
    },
    enableNativeTools: true,
    spawnImpl: () => ({ error: new Error('ENOENT: jdeps not found') })
  });
  assert.equal(enhanced.status, 'POTENTIALLY_REACHABLE');
  assert.equal(enhanced.enhancers[0].tool, 'layer3-framework-autoconfig-guard');

  // Mocked govulncheck confirming Go call-stack reachability
  const goEnhanced = enhanceReachability({
    repoDir: ROOT,
    ecosystem: 'go-mod',
    finding: { cveId: 'CVE-2024-99999', packageKey: 'golang.org/x/net' },
    baseReachability: { status: 'POTENTIALLY_REACHABLE', confidence: 0.6 },
    enableNativeTools: true,
    spawnImpl: () => ({ status: 0, stdout: '{"finding":{"osv":"CVE-2024-99999","trace":[{"frames":["main.go"]}]}}' })
  });
  assert.equal(goEnhanced.status, 'REACHABLE');
  assert.equal(goEnhanced.confidence, 0.98);
});

test('Enhancement 5: Immutable per-run archive, Jira/ServiceNow ticket export, worktree fallback, and Stop-Hook completion gate', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-enh5-'));

  // 1. Stop-Hook completion gate catches missing report and sealed test tampering
  const stopRepo = path.join(tmpDir, 'stop-repo');
  fs.mkdirSync(path.join(stopRepo, 'tests'), { recursive: true });
  const testFile = path.join(stopRepo, 'tests', 'test_app.py');
  fs.writeFileSync(testFile, 'def test_ok(): assert True\n', 'utf8');
  initSession(stopRepo, { ecosystem: 'python-pip' });
  registerCve(stopRepo, { cveId: 'CVE-2024-34064', packageKey: 'Jinja2', track: 'MINOR_OR_PATCH_UPGRADE', phase: 'EVIDENCE_READY' });
  sealBaselineFiles(stopRepo, 'CVE-2024-34064', ['tests/test_app.py']);

  const missingReportCheck = evaluateSessionCompletion(stopRepo);
  assert.equal(missingReportCheck.readyToComplete, false);
  assert.ok(missingReportCheck.issues.some((i) => i.ruleId === 'STOP-001'));

  writeHumanReviewReport(stopRepo);
  const missingBuildCheck = evaluateSessionCompletion(stopRepo);
  assert.equal(missingBuildCheck.readyToComplete, false, 'STOP-003 must BLOCK static-only remediation without real build evidence');
  assert.ok(missingBuildCheck.issues.some((i) => i.ruleId === 'STOP-003' && i.severity === 'BLOCK'));

  recordBuildVerification(stopRepo, { attempted: true, verified: true, status: 'BUILD_PASSED', exitCode: 0, command: 'pytest' });
  assert.equal(evaluateSessionCompletion(stopRepo).readyToComplete, true);

  // Tamper with sealed test file -> Stop-Hook catches GR-002 SHA-256 mismatch!
  fs.writeFileSync(testFile, 'def test_ok(): pass # weakened\n', 'utf8');
  const tamperedCheck = evaluateSessionCompletion(stopRepo);
  assert.equal(tamperedCheck.readyToComplete, false);
  assert.ok(tamperedCheck.issues.some((i) => i.ruleId === 'GR-002'));

  // 2. Git worktree fallback on non-git folder succeeds cleanly via copy
  const acq = acquireRepo('https://github.hkbank.internal/payments/demo', {
    workRoot: path.join(tmpDir, 'wt-work'),
    repoMap: { 'https://github.hkbank.internal/payments/demo': stopRepo },
    runId: 'wt-1',
    useWorktree: true
  });
  assert.equal(acq.sourceMode, 'repo-map-copy');
  assert.ok(fs.existsSync(acq.repoDir));

  // 3. Immutable per-run archive + Jira/ServiceNow ticket export generated on portfolio run
  const outDir = path.join(tmpDir, 'portfolio-out');
  const run = await runParallelPortfolio({
    csvPath: path.join(ROOT, 'examples', 'sample-ci-scan-report.csv'),
    repoMap: {
      'https://github.hkbank.internal/payments/hk-remittance-service': path.join(
        ROOT,
        'examples',
        'java-springboot-remittance'
      )
    },
    workRoot: path.join(tmpDir, 'p-work'),
    outDir,
    runId: '2026-12-15-audit-run',
    referenceDate: '2026-12-15'
  });

  assert.ok(fs.existsSync(run.outputs.archivedExecutiveSummaryPath), 'Immutable per-run archive must exist');
  assert.match(run.outputs.archivedExecutiveSummaryPath, /runs[\\/]+2026-12-15-audit-run[\\/]+EXECUTIVE_PORTFOLIO_SUMMARY\.md$/);
  assert.ok(fs.existsSync(run.outputs.ticketsJsonPath), 'tickets-export.json must exist');
  assert.ok(fs.existsSync(run.outputs.ticketsCsvPath), 'tickets-export.csv must exist');

  const ticketsPayload = JSON.parse(fs.readFileSync(run.outputs.ticketsJsonPath, 'utf8'));
  assert.ok(ticketsPayload.tickets.some((t) => t.ticketType === 'QUICK_WIN_BATCH'));
  assert.ok(ticketsPayload.tickets.some((t) => t.ticketType === 'MAJOR_UPGRADE_SCRUTINY'));
  assert.ok(ticketsPayload.tickets.some((t) => t.ticketType === 'ARCHITECT_DECISION_NO_FIX'));
});
