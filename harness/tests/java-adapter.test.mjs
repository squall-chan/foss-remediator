import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { detectAdapter, loadAdapter } from '../lib/adapter-loader.mjs';

function makeMavenRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-jadapt-'));
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.hkbank</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <properties>
    <snakeyaml.version>1.33</snakeyaml.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>\${snakeyaml.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
      <version>2.6</version>
    </dependency>
    <dependency>
      <groupId>commons-collections</groupId>
      <artifactId>commons-collections</artifactId>
      <version>3.2.1</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/DemoService.java'),
    `package com.hkbank;
import org.yaml.snakeyaml.Yaml;
import org.apache.commons.io.FileUtils;
import org.apache.commons.text.StringSubstitutor;
public class DemoService {
  Object parse(String y) { return new Yaml().load(y); }
  String size(long b) { return FileUtils.byteCountToDisplaySize(b); }
  String msg(String t) { return StringSubstitutor.createInterpolator().replace(t); }
}
`,
    'utf8'
  );
  return dir;
}

test('java-maven adapter detects Maven, resolves pom properties, and evaluates reachability conservatively', async () => {
  const dir = makeMavenRepo();
  try {
    const detected = await detectAdapter(dir);
    assert.equal(detected.ecosystem, 'java-maven');

    const inv = await detected.adapter.inventory(dir, { skipMavenExec: true });
    assert.equal(inv.format, 'cyclonedx-1.5');
    const snake = inv.components.find((c) => c.name === 'snakeyaml');
    assert.equal(snake.version, '1.33');

    // Reachable: snakeyaml
    const rSnake = await detected.adapter.reachability(dir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['new\\s+Yaml\\s*\\(', '\\.load\\s*\\(']
    });
    assert.equal(rSnake.status, 'REACHABLE');

    // Unreachable symbol in used package: commons-io FilenameUtils.normalize (even if mentioned in Javadoc comments!)
    fs.writeFileSync(
      path.join(dir, 'src/main/java/com/hkbank/CommentedService.java'),
      `package com.hkbank;
import org.apache.commons.io.FileUtils;
/**
 * Uses FileUtils only; FilenameUtils.normalize() is never called.
 */
public class CommentedService {
  // Do not call FilenameUtils.normalize here
  String fmt(long n) { return FileUtils.byteCountToDisplaySize(n); }
}
`,
      'utf8'
    );
    const rIo = await detected.adapter.reachability(dir, {
      cveId: 'CVE-2021-29425',
      packageKey: 'commons-io:commons-io',
      importPrefixes: ['org.apache.commons.io'],
      vulnerableSymbols: ['FilenameUtils\\.normalize']
    });
    assert.equal(rIo.status, 'UNREACHABLE');
    assert.ok(rIo.packageReferenceCount > 0);
    assert.equal(rIo.symbolMatchCount, 0);

    // Dead dependency: commons-collections
    const rDead = await detected.adapter.reachability(dir, {
      cveId: 'CVE-2015-7501',
      packageKey: 'commons-collections:commons-collections',
      importPrefixes: ['org.apache.commons.collections'],
      vulnerableSymbols: ['InvokerTransformer']
    });
    assert.equal(rDead.status, 'UNREACHABLE');
    assert.equal(rDead.packageReferenceCount, 0);

    // Conservative fallback when vulnerableSymbols is empty for a referenced package
    const rUnknown = await detected.adapter.reachability(dir, {
      cveId: 'CVE-2099-0001',
      packageKey: 'commons-io:commons-io',
      importPrefixes: ['org.apache.commons.io'],
      vulnerableSymbols: []
    });
    assert.equal(rUnknown.status, 'POTENTIALLY_REACHABLE');

    // Deterministic manifest remediation: Tier 1 removal + Tier 2 version bump
    const remDead = await detected.adapter.remediate(dir, {
      action: 'REMOVE_DEPENDENCY',
      packageKey: 'commons-collections:commons-collections'
    });
    assert.equal(remDead.applied, true);
    const remBump = await detected.adapter.remediate(dir, {
      action: 'UPDATE_VERSION',
      packageKey: 'org.yaml:snakeyaml',
      targetVersion: '2.2'
    });
    assert.equal(remBump.applied, true);

    const postInv = await detected.adapter.inventory(dir, { skipMavenExec: true });
    assert.equal(postInv.components.find((c) => c.name === 'commons-collections'), undefined);
    assert.equal(postInv.components.find((c) => c.name === 'snakeyaml').version, '2.2');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('polyglot blueprint adapters (node-npm, python-pip, dotnet-nuget) detect and inventory fixtures', async () => {
  const nodeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-node-'));
  const pyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-py-'));
  const netDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-net-'));
  try {
    fs.writeFileSync(path.join(nodeDir, 'package.json'), JSON.stringify({ dependencies: { express: '4.18.2' } }), 'utf8');
    fs.writeFileSync(path.join(pyDir, 'requirements.txt'), 'requests==2.28.1\n', 'utf8');
    fs.writeFileSync(
      path.join(netDir, 'BankApp.csproj'),
      '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>',
      'utf8'
    );

    const nodeAdapter = await loadAdapter('node-npm');
    assert.equal((await nodeAdapter.adapter.detect(nodeDir)).matched, true);
    assert.equal((await nodeAdapter.adapter.inventory(nodeDir)).components[0].version, '4.18.2');

    const pyAdapter = await loadAdapter('python-pip');
    assert.equal((await pyAdapter.adapter.detect(pyDir)).matched, true);
    assert.equal((await pyAdapter.adapter.inventory(pyDir)).components[0].version, '2.28.1');

    const netAdapter = await loadAdapter('dotnet-nuget');
    assert.equal((await netAdapter.adapter.detect(netDir)).matched, true);
    assert.equal((await netAdapter.adapter.inventory(netDir)).components[0].version, '12.0.3');
  } finally {
    fs.rmSync(nodeDir, { recursive: true, force: true });
    fs.rmSync(pyDir, { recursive: true, force: true });
    fs.rmSync(netDir, { recursive: true, force: true });
  }
});
