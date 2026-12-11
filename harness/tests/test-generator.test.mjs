import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { buildRepoMap } from '../lib/repo-map.mjs';
import {
  generateTestPlan,
  scaffoldTestCases,
  evaluateTestConfidence
} from '../lib/test-generator.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

function makeJavaRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-tgen-'));
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/remittance/controller'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/remittance/service'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank/remittance'), { recursive: true });

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/remittance/controller/RemittanceController.java'),
    `package com.hkbank.remittance.controller;
import com.hkbank.remittance.service.FxRuleService;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v1")
public class RemittanceController {
  private FxRuleService fxRuleService;
  @PostMapping("/fx-rules/parse")
  public Object parse(@RequestBody String y) { return fxRuleService.parseRule(y); }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/remittance/service/FxRuleService.java'),
    `package com.hkbank.remittance.service;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
public class FxRuleService {
  public Object parseRule(String y) { return new Yaml(new Constructor(Object.class)).load(y); }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/remittance/service/LegacyRateFeedClient.java'),
    `package com.hkbank.remittance.service;
import org.apache.commons.httpclient.HttpClient;
import org.apache.commons.httpclient.methods.GetMethod;
public class LegacyRateFeedClient {
  private final String baseUrl;
  public LegacyRateFeedClient(@Value("\${hkbank.rate-feed.base-url}") String baseUrl) { this.baseUrl = baseUrl; }
  public String fetchRawRateQuote(String currency) throws Exception {
    HttpClient client = new HttpClient();
    GetMethod m = new GetMethod(baseUrl + "/rates/" + currency);
    return String.valueOf(client.executeMethod(m));
  }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/test/java/com/hkbank/remittance/RemittanceApplicationTests.java'),
    'package com.hkbank.remittance;\nclass RemittanceApplicationTests { void contextLoads() {} }\n',
    'utf8'
  );
  return dir;
}

test('generateTestPlan and scaffoldTestCases build comprehensive Track D major-upgrade test matrix & JUnit 5 scaffold', () => {
  const dir = makeJavaRepo();
  try {
    const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor'],
      breakingChanges: ['Constructor(Class) removed; requires LoaderOptions']
    };

    const plan = generateTestPlan({
      repoDir: dir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding
    });

    assert.equal(plan.mode, 'MAJOR_UPGRADE_CONFIDENCE');
    assert.ok(plan.testCases.length >= 5);
    assert.ok(plan.testCases.some((tc) => tc.dimension === 'BREAKING_API_DELTA'));
    assert.ok(plan.testCases.some((tc) => tc.dimension === 'BOUNDARY_HAPPY_PATH'));
    assert.ok(plan.testCases.some((tc) => tc.dimension === 'EXPLOIT_OR_REMOVAL_PROOF'));
    assert.ok(fs.existsSync(plan.planJsonPath));
    assert.ok(fs.existsSync(plan.planMdPath));

    const preConf = evaluateTestConfidence({ repoDir: dir, repoMap, plan });
    assert.equal(preConf.ready, false);
    assert.ok(preConf.confidenceScore < 60);

    const scaffold = scaffoldTestCases({
      repoDir: dir,
      ecosystem: 'java-maven',
      plan,
      writeToTestDir: true
    });
    assert.equal(scaffold.writtenFiles.length, 1);
    const javaCode = fs.readFileSync(scaffold.writtenFiles[0], 'utf8');
    assert.match(javaCode, /@SpringBootTest/);
    assert.match(javaCode, /AutoConfigureMockMvc/);
    assert.match(javaCode, /CVE-2022-1471/);

    const updatedMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const postConf = evaluateTestConfidence({ repoDir: dir, repoMap: updatedMap, plan });
    assert.ok(postConf.confidenceScore > preConf.confidenceScore);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('generateTestPlan and scaffoldTestCases build Track E library-removal wire-contract + classpath-absence tests', () => {
  const dir = makeJavaRepo();
  try {
    const repoMap = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2014-3577',
      packageKey: 'commons-httpclient:commons-httpclient',
      installedVersion: '3.1',
      latestOverallVersion: '3.1',
      eol: true,
      importPrefixes: ['org.apache.commons.httpclient'],
      vulnerableSymbols: ['new\\s+HttpClient', 'GetMethod'],
      recommendedAlternatives: ['java.net.http.HttpClient']
    };

    const plan = generateTestPlan({
      repoDir: dir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.NO_FIX_REMEDIATION_PLAN,
      finding
    });

    assert.equal(plan.mode, 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE');
    assert.ok(plan.testCases.some((tc) => tc.dimension === 'WIRE_CONTRACT_SEAM'));
    assert.ok(plan.testCases.some((tc) => tc.dimension === 'EXPLOIT_OR_REMOVAL_PROOF'));

    const scaffold = scaffoldTestCases({
      repoDir: dir,
      ecosystem: 'java-maven',
      plan,
      writeToTestDir: false
    });
    assert.equal(scaffold.writtenFiles.length, 1);
    const code = fs.readFileSync(scaffold.writtenFiles[0], 'utf8');
    assert.match(code, /HttpServer\.create/);
    assert.match(code, /ClassNotFoundException|Class\.forName/);
    assert.match(code, /LegacyRateFeedClient/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scaffoldTestCases supports polyglot ecosystems (node-npm, python-pip, dotnet-nuget)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-polygen-'));
  try {
    for (const [eco, ext, expectedToken] of [
      ['node-npm', '.test.mjs', 'node:test'],
      ['python-pip', '.py', 'pytest'],
      ['dotnet-nuget', '.cs', 'Fact']
    ]) {
      const repoMap = { repoDir: dir, ecosystem: eco, files: [], summary: { endpoints: ['GET /health'] } };
      const plan = generateTestPlan({
        repoDir: dir,
        repoMap,
        ecosystem: eco,
        track: TRACKS.NO_FIX_REMEDIATION_PLAN,
        finding: {
          cveId: 'CVE-2099-1234',
          packageKey: 'legacy-lib',
          installedVersion: '1.0.0',
          importPrefixes: ['legacy-lib'],
          vulnerableSymbols: [],
          recommendedAlternatives: ['std-lib']
        }
      });
      const out = scaffoldTestCases({ repoDir: dir, ecosystem: eco, plan, writeToTestDir: false });
      assert.ok(out.writtenFiles[0].endsWith(ext), `Expected ${ext} for ${eco}`);
      assert.ok(fs.readFileSync(out.writtenFiles[0], 'utf8').includes(expectedToken));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
