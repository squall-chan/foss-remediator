import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { buildRepoMap } from '../lib/repo-map.mjs';
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from '../lib/impact-analyzer.mjs';

function makeFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-imp-'));
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/service'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/controller'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/controller/RemitController.java'),
    `package com.hkbank.controller;
import com.hkbank.service.FxRuleService;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v1/fx-rules")
public class RemitController {
  private FxRuleService fxRuleService;
  @PostMapping("/parse")
  public Object parse(String y) { return fxRuleService.parse(y); }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/service/FxRuleService.java'),
    `package com.hkbank.service;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
public class FxRuleService {
  public Object parse(String y) { return new Yaml(new Constructor(Object.class)).load(y); }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/service/LegacyRateFeedClient.java'),
    `package com.hkbank.service;
import org.apache.commons.httpclient.HttpClient;
public class LegacyRateFeedClient {
  public int ping() { return new HttpClient().hashCode(); }
}
`,
    'utf8'
  );
  return dir;
}

test('analyzeMajorUpgradeImpact produces coverage gap, transitive conflicts, and supplemented test proposal', () => {
  const dir = makeFixture();
  try {
    const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const res = analyzeMajorUpgradeImpact({
      repoDir: dir,
      repoMap,
      finding: {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor'],
        breakingChanges: ['Constructor(Class) removed; requires LoaderOptions']
      },
      reachability: {
        status: 'REACHABLE',
        transitiveParents: ['org.springframework.boot:spring-boot-starter:3.2.5'],
        evidence: [{ file: 'src/main/java/com/hkbank/service/FxRuleService.java', line: 5, snippet: 'new Yaml(...)' }]
      },
      apiDiffReport: 'REMOVED: org.yaml.snakeyaml.constructor.Constructor(java.lang.Class)'
    });
    assert.equal(res.coverageGap.coverageRatio, 0);
    assert.equal(res.transitiveConflicts.length, 1);
    assert.ok(res.supplementedTestProposal.length >= 3);
    assert.ok(fs.existsSync(res.markdownPath));
    const md = fs.readFileSync(res.markdownPath, 'utf8');
    assert.match(md, /Supplemented Test Case Proposal/i);
    assert.match(md, /LoaderOptions/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('generateNoFixProposal generates 5 ranked enterprise banking options and pauses for HITL sign-off', () => {
  const dir = makeFixture();
  try {
    const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const res = generateNoFixProposal({
      repoDir: dir,
      repoMap,
      finding: {
        cveId: 'CVE-2014-3577',
        packageKey: 'commons-httpclient:commons-httpclient',
        installedVersion: '3.1',
        latestOverallVersion: '3.1',
        eol: true,
        importPrefixes: ['org.apache.commons.httpclient'],
        vulnerableSymbols: ['new\\s+HttpClient'],
        recommendedAlternatives: ['java.net.http.HttpClient', 'org.springframework.web.client.RestClient']
      },
      reachability: {
        status: 'REACHABLE',
        evidence: [{ file: 'src/main/java/com/hkbank/service/LegacyRateFeedClient.java', line: 4, snippet: 'new HttpClient()' }]
      }
    });
    assert.equal(res.options.length, 5);
    assert.ok(res.options.some((o) => /Backport/i.test(o.title)));
    assert.ok(fs.existsSync(res.jsonPath));
    assert.ok(fs.existsSync(res.markdownPath));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
