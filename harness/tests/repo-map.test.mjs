import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { buildRepoMap, queryDependencySlice, getCoverageMap } from '../lib/repo-map.mjs';

function makeJavaFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-rmap-'));
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/controller'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/service'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank'), { recursive: true });

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/controller/RemitController.java'),
    `package com.hkbank.controller;
import com.hkbank.service.FxRuleService;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v1/fx")
public class RemitController {
  private final FxRuleService fxRuleService;
  @PostMapping("/parse")
  public String parse(@RequestBody String yaml) {
    return fxRuleService.parseRule(yaml);
  }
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
  public String parseRule(String yamlText) {
    Yaml yaml = new Yaml(new Constructor(Object.class));
    return String.valueOf(yaml.load(yamlText));
  }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/test/java/com/hkbank/AppSmokeTest.java'),
    `package com.hkbank;
public class AppSmokeTest {
  void contextLoads() {}
}
`,
    'utf8'
  );

  return dir;
}

test('buildRepoMap indexes roles, endpoints, imports, centrality ranks, and caches repo-map.json', () => {
  const dir = makeJavaFixture();
  try {
    const map = buildRepoMap(dir, { ecosystem: 'java-maven' });
    assert.ok(fs.existsSync(path.join(dir, '.foss-remediator', 'repo-map.json')));
    const ctrl = map.files.find((f) => f.path.endsWith('RemitController.java'));
    const svc = map.files.find((f) => f.path.endsWith('FxRuleService.java'));
    assert.equal(ctrl.role, 'controller');
    assert.ok(ctrl.httpEndpoints.some((e) => e.includes('/parse')));
    assert.equal(svc.role, 'service');
    assert.ok(svc.inboundRefs.includes(ctrl.path));
    assert.ok(svc.centralityScore > 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('queryDependencySlice enforces strict maxTokens budget and maps reaching endpoints + coverage gap', () => {
  const dir = makeJavaFixture();
  try {
    const map = buildRepoMap(dir, { ecosystem: 'java-maven' });
    const slice = queryDependencySlice(map, {
      repoDir: dir,
      importPrefixes: ['org.yaml.snakeyaml'],
      symbolPatterns: ['new\\s+Yaml', '\\.load\\s*\\('],
      maxTokens: 1500
    });
    assert.ok(slice.estimatedTokens <= 1500);
    assert.equal(slice.callSites.length, 1);
    assert.ok(slice.reachingEndpoints.some((e) => e.endpoint.includes('/parse')));
    assert.equal(slice.coveringTests.length, 0);

    const tight = queryDependencySlice(map, {
      repoDir: dir,
      importPrefixes: ['org.yaml.snakeyaml'],
      symbolPatterns: ['new\\s+Yaml'],
      maxTokens: 40
    });
    assert.ok(tight.estimatedTokens <= 40 || tight.truncated === true);

    const cov = getCoverageMap(map, [slice.callSites[0].file]);
    assert.equal(cov.coverageRatio, 0);
    assert.equal(cov.uncoveredFiles.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
