import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import * as mavenAdapter from '../../adapters/java-maven/adapter.mjs';
import * as npmAdapter from '../../adapters/node-npm/adapter.mjs';
import * as pipAdapter from '../../adapters/python-pip/adapter.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { classifyTrack } from '../lib/sca-normalizer.mjs';
import {
  enhanceReachability,
  parseJvmClassLoadLog
} from '../lib/native-reachability.mjs';
import { writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { initSession, registerCve } from '../lib/state-machine.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

test('Trap 1: Uncataloged Java CVE with empty importPrefixes fails closed to POTENTIALLY_REACHABLE (never Track B removal)', async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap1-'));
  fs.mkdirSync(path.join(tmpRepo, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(path.join(tmpRepo, 'src', 'main', 'java', 'com', 'bank', 'App.java'), 'public class App {}', 'utf8');

  const rEmpty = await mavenAdapter.reachability(tmpRepo, {
    cveId: 'CVE-2026-99991',
    packageKey: 'com.acme:unknown-crypto-lib',
    importPrefixes: [],
    vulnerableSymbols: []
  });
  assert.equal(rEmpty.status, 'POTENTIALLY_REACHABLE', 'Uncataloged CVE without symbol metadata must fail closed');

  const rMissingAll = await mavenAdapter.reachability(tmpRepo, {
    cveId: 'CVE-2026-99992',
    packageKey: '',
    importPrefixes: [],
    vulnerableSymbols: []
  });
  assert.equal(rMissingAll.status, 'POTENTIALLY_REACHABLE');
});

test('Trap 2: Non-code templates (Jinja2 HTML) and Java resources/SPI (META-INF/services) prevent false UNREACHABLE', async () => {
  // 2a. Python Jinja2 |xmlattr inside templates/receipt.html (NOT inside app.py)
  const pyRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap2-py-'));
  fs.mkdirSync(path.join(pyRepo, 'templates'), { recursive: true });
  fs.writeFileSync(path.join(pyRepo, 'app.py'), 'from flask import Flask, render_template\napp = Flask(__name__)\n', 'utf8');
  fs.writeFileSync(path.join(pyRepo, 'templates', 'receipt.html'), '<div {{ attrs|xmlattr }}>Paid</div>\n', 'utf8');

  const pyReach = await pipAdapter.reachability(pyRepo, {
    cveId: 'CVE-2024-34064',
    packageKey: 'Jinja2',
    importPrefixes: ['jinja2'],
    vulnerableSymbols: ['xmlattr', '\\|\\s*xmlattr']
  });
  assert.equal(pyReach.status, 'REACHABLE', 'Must catch |xmlattr in Jinja2 HTML templates');
  assert.ok(pyReach.evidence.some((e) => e.file === 'templates/receipt.html'));

  // 2b. Java META-INF/services SPI reference in src/main/resources
  const javaRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap2-java-'));
  fs.mkdirSync(path.join(javaRepo, 'src', 'main', 'java'), { recursive: true });
  fs.mkdirSync(path.join(javaRepo, 'src', 'main', 'resources', 'META-INF', 'services'), { recursive: true });
  fs.writeFileSync(
    path.join(javaRepo, 'src', 'main', 'resources', 'META-INF', 'services', 'com.bank.Codec'),
    'org.apache.commons.io.input.AutoCloseInputStream\n',
    'utf8'
  );
  const javaReach = await mavenAdapter.reachability(javaRepo, {
    cveId: 'CVE-2021-29425',
    packageKey: 'commons-io:commons-io',
    importPrefixes: ['org.apache.commons.io'],
    vulnerableSymbols: ['FilenameUtils\\.normalize']
  });
  assert.equal(javaReach.status, 'POTENTIALLY_REACHABLE', 'SPI reference in META-INF/services must prevent UNREACHABLE');
  assert.ok(javaReach.configRefCount >= 1);
});

test('Trap 3: Cross-file re-export and wrapper propagation catches indirect vulnerable symbol invocation', async () => {
  const jsRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap3-js-'));
  fs.mkdirSync(path.join(jsRepo, 'src', 'utils'), { recursive: true });
  fs.writeFileSync(path.join(jsRepo, 'package.json'), JSON.stringify({ name: 'portal', dependencies: { marked: '3.0.8' } }), 'utf8');
  // File A imports & re-exports marked (does NOT call marked() itself)
  fs.writeFileSync(path.join(jsRepo, 'src', 'utils', 'markdown.js'), "export { default as marked } from 'marked';\n", 'utf8');
  // File B imports File A and invokes marked(input) without directly importing 'marked'
  fs.writeFileSync(
    path.join(jsRepo, 'src', 'App.jsx'),
    "import { marked } from './utils/markdown';\nexport function renderNote(md) { return marked(md); }\n",
    'utf8'
  );

  const finding = {
    cveId: 'CVE-2022-21680',
    packageKey: 'marked',
    importPrefixes: ['marked'],
    vulnerableSymbols: ['\\bmarked\\s*\\(']
  };
  const base = await npmAdapter.reachability(jsRepo, finding);
  assert.equal(base.status, 'UNREACHABLE', 'Single-file scanner misses cross-file call before Layer 2');

  const repoMap = buildRepoMap(jsRepo, { ecosystem: 'node-npm' });
  const enhanced = enhanceReachability({
    repoDir: jsRepo,
    repoMap,
    ecosystem: 'node-npm',
    finding,
    baseReachability: base,
    inventory: { resolutionSource: 'package-lock.json', components: [{ name: 'marked', direct: true }] }
  });
  assert.equal(enhanced.status, 'REACHABLE', 'Layer 2 cross-file propagation MUST catch indirect marked(md) call');
  assert.equal(enhanced.verdictLevel, 'PROVEN_REACHABLE');
  assert.ok(enhanced.evidence.some((e) => e.kind === 'cross-file-vulnerable-symbol' && e.file === 'src/App.jsx'));
});

test('Trap 4 & 5: Dynamic loaders (Class.forName / importlib / dynamic import) and unresolved transitive graph fail closed', () => {
  // 4a. Java Class.forName blocks false UNREACHABLE
  const javaRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap4-java-'));
  fs.mkdirSync(path.join(javaRepo, 'src', 'main', 'java'), { recursive: true });
  fs.writeFileSync(
    path.join(javaRepo, 'src', 'main', 'java', 'PluginLoader.java'),
    'public class PluginLoader { Object load(String n) throws Exception { return Class.forName(n).getDeclaredConstructor().newInstance(); } }\n',
    'utf8'
  );

  const dynEnh = enhanceReachability({
    repoDir: javaRepo,
    ecosystem: 'java-maven',
    finding: { cveId: 'CVE-2021-29425', packageKey: 'commons-io:commons-io', importPrefixes: ['org.apache.commons.io'] },
    baseReachability: { status: 'UNREACHABLE', confidence: 0.9, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'mvn-dependency-tree', components: [{ group: 'commons-io', name: 'commons-io', direct: true }] }
  });
  assert.equal(dynEnh.status, 'POTENTIALLY_REACHABLE');
  assert.equal(dynEnh.vexEligible, false);
  assert.ok(dynEnh.failClosedReasons.some((r) => r.includes('dynamic-classload')));

  // 5. Unresolved static dependency graph blocks dead removal of non-direct/transitive package
  const cleanRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap5-'));
  const transEnh = enhanceReachability({
    repoDir: cleanRepo,
    ecosystem: 'java-maven',
    finding: { cveId: 'CVE-2015-7501', packageKey: 'commons-collections:commons-collections', importPrefixes: ['org.apache.commons.collections'] },
    baseReachability: { status: 'UNREACHABLE', confidence: 0.92, packageReferenceCount: 0, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'pom-xml-static', components: [{ group: 'commons-collections', name: 'commons-collections', direct: false }] }
  });
  assert.equal(transEnh.status, 'POTENTIALLY_REACHABLE');
  assert.equal(transEnh.deadRemovalEligible, false);
});

test('Trap 6 & 7: Layer 5 runtime JVM classload proof overrides false static UNREACHABLE, and KEV/preferMinorOverVex enforce fail-closed routing', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-trap6-'));
  const finding = {
    cveId: 'CVE-2021-29425',
    packageKey: 'commons-io:commons-io',
    installedVersion: '2.6',
    fixedVersions: ['2.7', '2.16.1'],
    importPrefixes: ['org.apache.commons.io'],
    vulnerableSymbols: ['FilenameUtils\\.normalize'],
    kev: true
  };

  // 6a. JVM -Xlog:class+load shows FilenameUtils WAS actually loaded at runtime -> MUST override static UNREACHABLE to REACHABLE!
  const jvmLog = [
    '[0.120s][info][class,load] java.lang.Object source: jrt:/java.base',
    '[0.455s][info][class,load] org.apache.commons.io.FilenameUtils source: file:/app/lib/commons-io-2.6.jar'
  ].join('\n');
  assert.ok(parseJvmClassLoadLog(jvmLog).includes('org.apache.commons.io.FilenameUtils'));

  const runtimeHit = enhanceReachability({
    repoDir: tmpRepo,
    ecosystem: 'java-maven',
    finding,
    baseReachability: { status: 'UNREACHABLE', confidence: 0.88, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'mvn-dependency-tree', components: [{ group: 'commons-io', name: 'commons-io', direct: true }] },
    runtimeTrace: jvmLog
  });
  assert.equal(runtimeHit.status, 'REACHABLE');
  assert.equal(runtimeHit.runtimeConfirmed, true);
  assert.equal(runtimeHit.confidence, 0.99);

  // 7a. High-risk KEV CVE WITHOUT runtime 0-load proof -> vexEligible === false -> routes to Track C minor upgrade (not OpenVEX!)
  const kevStaticOnly = enhanceReachability({
    repoDir: tmpRepo,
    ecosystem: 'java-maven',
    finding,
    baseReachability: { status: 'UNREACHABLE', confidence: 0.88, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'mvn-dependency-tree', components: [{ group: 'commons-io', name: 'commons-io', direct: true }] }
  });
  assert.equal(kevStaticOnly.verdictLevel, 'STATICALLY_UNREACHABLE_REQUIRES_VERIFICATION');
  assert.equal(kevStaticOnly.vexEligible, false);
  const kevRoute = classifyTrack(finding, kevStaticOnly, { referenceDate: '2026-12-15' });
  assert.equal(kevRoute.track, 'MINOR_OR_PATCH_UPGRADE', 'KEV without runtime proof must prefer safe minor upgrade over OpenVEX');

  // 6b. With 30-day prod runtime telemetry confirming 0 loads -> unlocks VERIFIED_UNREACHABLE & OpenVEX!
  const runtimeZero = enhanceReachability({
    repoDir: tmpRepo,
    ecosystem: 'java-maven',
    finding,
    baseReachability: { status: 'UNREACHABLE', confidence: 0.88, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'mvn-dependency-tree', components: [{ group: 'commons-io', name: 'commons-io', direct: true }] },
    runtimeTrace: {
      source: 'jvm-agent',
      observationWindowDays: 30,
      loadedClasses: ['java.lang.String', 'com.hkbank.RemittanceController'],
      executedSymbols: []
    }
  });
  assert.equal(runtimeZero.verdictLevel, 'VERIFIED_UNREACHABLE');
  assert.equal(runtimeZero.runtimeVerifiedZeroLoads, true);
  assert.equal(runtimeZero.vexEligible, true);
  assert.equal(classifyTrack(finding, runtimeZero, { referenceDate: '2026-12-15' }).track, 'OPENVEX_NOT_AFFECTED');

  // 7b. preferMinorOverVex=true chooses safe Track C minor upgrade when no runtime 0-load proof exists
  const nonKevFinding = { ...finding, kev: false };
  const nonKevStatic = enhanceReachability({
    repoDir: tmpRepo,
    ecosystem: 'java-maven',
    finding: nonKevFinding,
    baseReachability: { status: 'UNREACHABLE', confidence: 0.88, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
    inventory: { resolutionSource: 'mvn-dependency-tree', components: [{ group: 'commons-io', name: 'commons-io', direct: true }] }
  });
  assert.equal(
    classifyTrack(nonKevFinding, nonKevStatic, { referenceDate: '2026-12-15', preferMinorOverVex: true }).track,
    'MINOR_OR_PATCH_UPGRADE'
  );

  // Verify DEEP_DIVE.md renders Reachability Verification & Fail-Closed Proof cleanly
  initSession(tmpRepo, { ecosystem: 'java-maven' });
  registerCve(tmpRepo, {
    cveId: 'CVE-2021-29425',
    packageKey: 'commons-io:commons-io',
    installedVersion: '2.6',
    targetVersion: '2.16.1',
    track: 'MINOR_OR_PATCH_UPGRADE',
    phase: 'EVIDENCE_READY',
    reachability: kevStaticOnly.status,
    reachabilityProof: {
      verdictLevel: kevStaticOnly.verdictLevel,
      confidence: kevStaticOnly.confidence,
      vexEligible: kevStaticOnly.vexEligible,
      deadRemovalEligible: kevStaticOnly.deadRemovalEligible,
      graphResolved: kevStaticOnly.graphResolved,
      runtimeConfirmed: false,
      runtimeVerifiedZeroLoads: false,
      failClosedReasons: kevStaticOnly.failClosedReasons,
      proofSummary: kevStaticOnly.proofSummary
    }
  });
  const rep = writeHumanReviewReport(tmpRepo);
  const dd = fs.readFileSync(path.join(path.dirname(rep.reportPath), 'CVE-2021-29425', 'DEEP_DIVE.md'), 'utf8');
  assert.match(dd, /## Reachability Verification & Fail-Closed Proof/);
  assert.match(dd, /STATICALLY_UNREACHABLE_REQUIRES_VERIFICATION/);
  assert.equal(validateMarkdownFormat(dd).valid, true);
});
