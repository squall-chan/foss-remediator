import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { detectAdapter } from '../lib/adapter-loader.mjs';
import {
  RECOVERY_ACTIONS,
  buildFailureReasoningPacket,
  captureManifestSnapshot,
  runBestEffortBuildRecovery,
  validateRecoveryHypothesis
} from '../lib/build-failure-recovery.mjs';
import { executeDeterministicCodemod } from '../lib/codemod-executor.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { buildNexusMinorCandidateLadder, reconcileFixWithNexus } from '../lib/nexus-registry.mjs';
import { emitWakeUpEvent, formatCoalescedWakePrompt, readPendingWakeQueue } from '../lib/opencode-v1-wakeup.mjs';
import { runSingleRepoDeterministicPipeline } from '../lib/portfolio-orchestrator.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { initSession, registerCve, TRACKS } from '../lib/state-machine.mjs';
import {
  auditTestSuiteQuality,
  evaluateTestConfidence,
  generateTestPlan,
  scaffoldTestCases
} from '../lib/test-generator.mjs';
import { executeFossTool, filterToolsForRole, FOSS_TOOL_SCHEMAS } from '../lib/tool-dispatcher.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMavenRepo(dir, depsXml, extraJavaFiles = {}) {
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/treasury'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank/treasury'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.hkbank</groupId>
  <artifactId>treasury-settlement</artifactId>
  <version>1.0.0</version>
  <dependencies>
${depsXml}
  </dependencies>
</project>
`,
    'utf8'
  );
  for (const [rel, content] of Object.entries(extraJavaFiles)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

test('tw-1: Range-aware Nexus reconciliation sources latest non-quarantined EOL-safe minor >= minFix floor and builds candidate ladder', () => {
  // Advisory floor is 2.15.2 (quarantined in Nexus!), while Nexus has newer safe minors 2.15.4 & 2.17.2 + prerelease 2.18.0-rc1
  const recon = reconcileFixWithNexus({
    packageKey: 'com.fasterxml.jackson.core:jackson-databind',
    installedVersion: '2.13.4',
    reliableFixedVersions: ['2.15.2'],
    nexusInfo: {
      queried: true,
      availableVersions: ['2.13.4', '2.15.1', '2.15.4', '2.17.2', '2.18.0-rc1', '3.0.0'],
      quarantinedVersions: ['2.15.2']
    },
    referenceDate: '2026-12-17'
  });

  assert.equal(recon.status, 'MATCHED_NEWER_NEXUS_MINOR');
  assert.equal(recon.selectedVersion, '2.17.2');
  assert.equal(recon.upgradeKind, 'SAME_MAJOR');
  assert.deepEqual(recon.sameMajorCandidateLadder, ['2.17.2', '2.15.4']);
  assert.deepEqual(recon.nexusExpandedCandidates, ['2.15.4', '2.17.2']);
  assert.ok(!recon.sameMajorCandidateLadder.includes('2.18.0-rc1'), 'must skip prerelease candidates');
  assert.ok(!recon.sameMajorCandidateLadder.includes('2.15.1'), 'must never pick version below minSafeFixFloor');

  // Companion/transitive minor ladder builder works for non-CVE packages too
  const compLadder = buildNexusMinorCandidateLadder({
    packageKey: 'com.fasterxml.jackson.core:jackson-core',
    installedVersion: '2.13.4',
    nexusInfo: {
      availableVersions: ['2.13.4', '2.15.4', '2.17.2', '3.0.0'],
      quarantinedVersions: ['2.15.2']
    },
    referenceDate: '2026-12-17'
  });
  assert.equal(compLadder.latestSafeMinor, '2.17.2');
  assert.deepEqual(compLadder.versions, ['2.17.2', '2.15.4']);
});

test('tw-2: Stage 0B computational minor-ladder step-down & Stage 0C poison-pill bisection recover builds at 0 LLM tokens', async () => {
  // 2A: Stage 0B — latest minor 2.17.2 fails build; Stage 0B steps down to compatible 2.15.4 (>= floor 2.15.2) at 0 tokens!
  const repoA = mkTmp('foss-tw2a-');
  try {
    makeMavenRepo(
      repoA,
      `    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.17.2</version>
    </dependency>`
    );
    const det = await detectAdapter(repoA);
    const nexusMap = new Map([
      [
        'com.fasterxml.jackson.core:jackson-databind',
        {
          queried: true,
          availableVersions: ['2.13.4', '2.15.4', '2.17.2'],
          quarantinedVersions: ['2.15.2']
        }
      ]
    ]);
    let reasonerCalls = 0;
    const rec = await runBestEffortBuildRecovery({
      repoDir: repoA,
      appName: 'treasury-a',
      ecosystem: 'java-maven',
      adapter: det.adapter,
      appliedCves: [
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.4',
          targetVersion: '2.17.2',
          patched: true,
          minSameMajorFixFloor: '2.15.2',
          sameMajorCandidateLadder: ['2.17.2', '2.15.4']
        }
      ],
      initialBuildResult: { passed: false, error: 'COMPILATION ERROR: method incompatible in 2.17.2' },
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repoA, 'pom.xml'), 'utf8');
        return pom.includes('<version>2.15.4</version>')
          ? { passed: true, output: 'BUILD SUCCESS' }
          : { passed: false, error: 'COMPILATION ERROR: still failing' };
      },
      nexusResultsByKey: nexusMap,
      reasonerCallback: async () => {
        reasonerCalls += 1;
        return null;
      },
      referenceDate: '2026-12-17'
    });

    assert.equal(rec.recovered, true);
    assert.equal(rec.recoveredBy, 'COMPUTATIONAL_MINOR_LADDER_ZERO_TOKEN');
    assert.equal(rec.updatedTargetVersions['CVE-2022-42003'], '2.15.4');
    assert.equal(reasonerCalls, 0, 'Stage 0B must recover at 0 LLM calls');
    assert.match(fs.readFileSync(path.join(repoA, 'pom.xml'), 'utf8'), /<version>2\.15\.4<\/version>/);
  } finally {
    fs.rmSync(repoA, { recursive: true, force: true });
  }

  // 2B: Stage 0C — Poison-Pill Bisection preserves clean Quick Win (commons-text) while isolating broken CVE (jackson-databind)
  const repoB = mkTmp('foss-tw2b-');
  try {
    makeMavenRepo(
      repoB,
      `    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.13.4</version>
    </dependency>`
    );
    const det = await detectAdapter(repoB);
    const prePatchSnapshot = captureManifestSnapshot(repoB);

    // Apply both Quick Wins (simulating batch failure caused only by jackson-databind)
    await det.adapter.remediate(repoB, {
      action: 'UPDATE_VERSION',
      packageKey: 'org.apache.commons:commons-text',
      targetVersion: '1.11.0'
    });
    await det.adapter.remediate(repoB, {
      action: 'UPDATE_VERSION',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      targetVersion: '2.17.2'
    });

    const rec = await runBestEffortBuildRecovery({
      repoDir: repoB,
      appName: 'treasury-b',
      ecosystem: 'java-maven',
      adapter: det.adapter,
      prePatchSnapshot,
      appliedCves: [
        {
          cveId: 'CVE-2022-42889',
          packageKey: 'org.apache.commons:commons-text',
          installedVersion: '1.9',
          targetVersion: '1.11.0',
          patched: true
        },
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.4',
          targetVersion: '2.17.2',
          patched: true
        }
      ],
      initialBuildResult: { passed: false, error: 'COMPILATION ERROR: jackson-databind 2.17.2 incompatible' },
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repoB, 'pom.xml'), 'utf8');
        if (pom.includes('<artifactId>jackson-databind</artifactId>\n      <version>2.17.2</version>')) {
          return { passed: false, error: 'COMPILATION ERROR: jackson-databind 2.17.2 failed' };
        }
        return { passed: true, output: 'BUILD SUCCESS' };
      },
      referenceDate: '2026-12-17'
    });

    assert.equal(rec.partialQuickWinsPreserved, true);
    assert.equal(rec.buildStatus, 'BUILD_PASSED_PARTIAL_QUICK_WINS');
    assert.deepEqual(rec.cleanCveIds, ['CVE-2022-42889']);
    assert.deepEqual(rec.breakingCveIds, ['CVE-2022-42003']);
    const finalPom = fs.readFileSync(path.join(repoB, 'pom.xml'), 'utf8');
    assert.match(finalPom, /<artifactId>commons-text<\/artifactId>\s*<version>1\.11\.0<\/version>/);
    assert.match(finalPom, /<artifactId>jackson-databind<\/artifactId>\s*<version>2\.13\.4<\/version>/);
  } finally {
    fs.rmSync(repoB, { recursive: true, force: true });
  }
});

test('tw-3: Bounded inferential build-failure reasoner + policy fence + SQLite FTS5 flywheel replay + Turn-1 wake-up packet', async () => {
  const dataDir = mkTmp('foss-tw3-ledger-');
  const repo1 = mkTmp('foss-tw3-repo1-');
  const repo2 = mkTmp('foss-tw3-repo2-');
  const wakeDir = mkTmp('foss-tw3-wake-');
  const ledger = openCyberLedger(dataDir);

  try {
    const skewedPom = `    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.17.2</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-core</artifactId>
      <version>2.13.4</version>
    </dependency>`;
    makeMavenRepo(repo1, skewedPom);
    makeMavenRepo(repo2, skewedPom);

    const det1 = await detectAdapter(repo1);
    const det2 = await detectAdapter(repo2);

    const queryNexusFn = async ({ packageKey }) => {
      if (packageKey === 'com.fasterxml.jackson.core:jackson-core') {
        return {
          queried: true,
          availableVersions: ['2.13.4', '2.15.4', '2.17.2', '3.0.0'],
          quarantinedVersions: ['2.15.2']
        };
      }
      return {
        queried: true,
        availableVersions: ['2.13.4', '2.17.2'],
        quarantinedVersions: []
      };
    };

    const skewError =
      'java.lang.NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.streamReadConstraints() — mismatch between com.fasterxml.jackson.core:jackson-databind:2.17.2 and com.fasterxml.jackson.core:jackson-core:2.13.4';

    let repo1Attempts = 0;
    const rec1 = await runBestEffortBuildRecovery({
      repoDir: repo1,
      appName: 'fx-service-1',
      ecosystem: 'java-maven',
      adapter: det1.adapter,
      appliedCves: [
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.4',
          targetVersion: '2.17.2',
          patched: true,
          minSameMajorFixFloor: '2.15.2'
        }
      ],
      initialBuildResult: { passed: false, error: skewError },
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repo1, 'pom.xml'), 'utf8');
        const coreAligned = /<artifactId>jackson-core<\/artifactId>\s*<version>2\.17\.2<\/version>/.test(pom);
        return coreAligned ? { passed: true, output: 'BUILD SUCCESS' } : { passed: false, error: skewError };
      },
      queryNexusFn,
      ledger,
      reasonerCallback: async (packet, { attempt }) => {
        repo1Attempts += 1;
        // Verify packet exposed closed Nexus candidate menu for companion jackson-core!
        assert.ok(packet.verifiedCandidateMenu['com.fasterxml.jackson.core:jackson-core']);
        assert.deepEqual(
          packet.verifiedCandidateMenu['com.fasterxml.jackson.core:jackson-core'].sameMajorCandidateLadder,
          ['2.17.2', '2.15.4']
        );
        if (attempt === 1) {
          // Adversarial hallucinated version -> MUST be blocked by computational policy fence!
          return {
            action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
            changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-core', targetVersion: '2.99.99' }]
          };
        }
        if (attempt === 2) {
          // Adversarial silent major jump -> MUST be blocked by GR-007!
          return {
            action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
            changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-core', targetVersion: '3.0.0' }]
          };
        }
        // Valid Turn 3 hypothesis: align companion jackson-core to verified 2.17.2!
        return {
          action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
          changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-core', targetVersion: '2.17.2' }],
          rationale: 'Align companion jackson-core to matching minor 2.17.2 from verified Nexus menu'
        };
      },
      referenceDate: '2026-12-17'
    });

    assert.equal(rec1.recovered, true);
    assert.equal(rec1.recoveredBy, 'INFERENTIAL_REASONER_VERIFIED');
    assert.equal(repo1Attempts, 3);
    assert.equal(rec1.trace.filter((t) => t.rejectedByPolicyFence).length, 2, 'must block both hallucinated & major-jump hypotheses');
    assert.ok(fs.existsSync(rec1.packet.packetPath), 'must persist BUILD_FAILURE_PACKET.json');

    // Repo 2 hits the EXACT same companion skew -> Stage 0A FTS5 Flywheel solves it at 0 LLM calls!
    let repo2ReasonerCalls = 0;
    const rec2 = await runBestEffortBuildRecovery({
      repoDir: repo2,
      appName: 'fx-service-2',
      ecosystem: 'java-maven',
      adapter: det2.adapter,
      appliedCves: [
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.4',
          targetVersion: '2.17.2',
          patched: true,
          minSameMajorFixFloor: '2.15.2'
        }
      ],
      initialBuildResult: { passed: false, error: skewError },
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repo2, 'pom.xml'), 'utf8');
        const coreAligned = /<artifactId>jackson-core<\/artifactId>\s*<version>2\.17\.2<\/version>/.test(pom);
        return coreAligned ? { passed: true, output: 'BUILD SUCCESS' } : { passed: false, error: skewError };
      },
      queryNexusFn,
      ledger,
      reasonerCallback: async () => {
        repo2ReasonerCalls += 1;
        return null;
      },
      referenceDate: '2026-12-17'
    });

    assert.equal(rec2.recovered, true);
    assert.equal(rec2.recoveredBy, 'FTS5_VERIFIED_RECIPE_ZERO_TOKEN');
    assert.equal(repo2ReasonerCalls, 0, 'FTS5 flywheel must solve second repo with 0 inferential calls');

    // Verify bounded EscalationPacket embeds cleanly inside OpenCode v1.19.x automatic wake-up prompt!
    await emitWakeUpEvent({
      wakeDir,
      eventType: 'AGENT_BUILD_RECOVERY_NEEDED',
      priority: 'HIGH',
      appName: 'fx-service-1',
      summary: 'Build failed due to companion skew',
      escalationPacket: rec1.packet
    });
    const pending = readPendingWakeQueue(wakeDir);
    assert.equal(pending.length, 1);
    const wakePrompt = formatCoalescedWakePrompt(pending);
    assert.match(wakePrompt, /Pre-Assembled Escalation Packet \(Turn-1 Context\)/);
    assert.match(wakePrompt, /BUILD-FAILURE RECOVERY PACKET/);
    assert.match(wakePrompt, /jackson-core/);
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(repo1, { recursive: true, force: true });
    fs.rmSync(repo2, { recursive: true, force: true });
    fs.rmSync(wakeDir, { recursive: true, force: true });
  }
});

test('tw-4: Tier-0.5 deterministic AST codemod migrates SnakeYAML 1.x->2.x at 0 tokens and rolls back cleanly on build failure', async () => {
  const repo = mkTmp('foss-tw4-codemod-');
  const playbookDir = mkTmp('foss-tw4-pb-');
  try {
    const origYamlService = `package com.hkbank.treasury;

import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public class YamlRuleParser {
    public Object parseSafe(String raw) {
        Yaml yaml = new Yaml(new SafeConstructor());
        return yaml.load(raw);
    }
    public YamlRuleParser parseTyped(String raw) {
        Yaml yaml = new Yaml(new Constructor(YamlRuleParser.class));
        return yaml.load(raw);
    }
}
`;
    makeMavenRepo(
      repo,
      `    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>2.2</version>
    </dependency>`,
      { 'src/main/java/com/hkbank/treasury/YamlRuleParser.java': origYamlService }
    );

    // 1. Rollback verification when buildProbe fails
    const failedRun = await executeDeterministicCodemod({
      repoDir: repo,
      ecosystem: 'java-maven',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      cveId: 'CVE-2022-1471',
      buildProbe: async () => ({ passed: false, error: 'Simulated build failure' })
    });
    assert.equal(failedRun.applied, false);
    assert.equal(failedRun.rolledBack, true);
    assert.equal(
      fs.readFileSync(path.join(repo, 'src/main/java/com/hkbank/treasury/YamlRuleParser.java'), 'utf8'),
      origYamlService,
      'Must roll back to exact original bytes on build failure'
    );

    // 2. Successful 0-token migration + playbook promotion
    const okRun = await executeDeterministicCodemod({
      repoDir: repo,
      ecosystem: 'java-maven',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      cveId: 'CVE-2022-1471',
      playbookDir,
      buildProbe: async () => ({ passed: true, output: 'BUILD SUCCESS' })
    });
    assert.equal(okRun.applied, true);
    assert.equal(okRun.tokensUsed, 0);
    assert.equal(okRun.recipeId, 'snakeyaml-1-to-2-loader-options');
    assert.ok(okRun.playbookSaved, 'Must save verified playbook for sibling repos');

    const migrated = fs.readFileSync(path.join(repo, 'src/main/java/com/hkbank/treasury/YamlRuleParser.java'), 'utf8');
    assert.match(migrated, /import org\.yaml\.snakeyaml\.LoaderOptions;/);
    assert.match(migrated, /new SafeConstructor\(new LoaderOptions\(\)\)/);
    assert.match(migrated, /new Constructor\(YamlRuleParser\.class, new LoaderOptions\(\)\)/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(playbookDir, { recursive: true, force: true });
  }
});

test('tw-5: Dynamic test-spec.json (no hardcoded demo routes) & GR-010 computational anti-tautology + mock-isolation sensor', async () => {
  const repo = mkTmp('foss-tw5-gr010-');
  try {
    makeMavenRepo(
      repo,
      `    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>`,
      {
        'src/main/java/com/hkbank/treasury/TreasuryController.java': `package com.hkbank.treasury;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v2/treasury")
public class TreasuryController {
    private final TreasuryParser parser;
    public TreasuryController(TreasuryParser p) { this.parser = p; }
    @PostMapping("/settle")
    public String settle(@RequestBody String body) { return parser.parse(body); }
}
`,
        'src/main/java/com/hkbank/treasury/TreasuryParser.java': `package com.hkbank.treasury;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
public class TreasuryParser {
    public String parse(String raw) {
        Yaml yaml = new Yaml(new Constructor(Object.class));
        return String.valueOf(yaml.load(raw));
    }
}
`
      }
    );

    initSession(repo, { ecosystem: 'java-maven' });
    registerCve(repo, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      importPrefixes: ['org.yaml.snakeyaml']
    });

    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor']
    };

    const plan = generateTestPlan({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding
    });

    assert.ok(fs.existsSync(plan.testSpecPath), 'must emit test-spec.json');
    assert.ok(
      plan.testSpec.endpoints.some((e) => e.path.includes('/treasury') || e.path.includes('/settle')),
      'test-spec.json must extract actual repository endpoint'
    );
    assert.ok(plan.testSpec.forbiddenMockPrefixes.includes('org.yaml.snakeyaml'));

    const scaf = scaffoldTestCases({ repoDir: repo, repoMap, ecosystem: 'java-maven', plan, writeToTestDir: true });
    const scaffoldPath = scaf.writtenFiles[0];
    const scaffoldSrc = fs.readFileSync(scaffoldPath, 'utf8');
    assert.ok(!scaffoldSrc.includes('/api/v1/fx-rules/parse'), 'must NEVER hardcode legacy demo route');
    assert.ok(!scaffoldSrc.includes('!verifyExploit || true'), 'must NEVER emit tautological exploit assertion');
    assert.match(scaffoldSrc, /UNIMPLEMENTED_EXPLOIT_PROOF/);

    // 1. GR-010 MUST block sealing an unmodified scaffold containing UNIMPLEMENTED_EXPLOIT_PROOF
    const relScaf = path.relative(repo, scaffoldPath).replace(/\\/g, '/');
    await assert.rejects(
      () => executeFossTool('foss_state', { action: 'seal-baseline', targetDir: repo, cveId: 'CVE-2022-1471', files: [relScaf] }, repo),
      /GR-010 BLOCKED seal-baseline/
    );

    // 2. GR-010 MUST catch target-library mocking (@MockBean private Yaml yaml) & tautology (assertTrue(true))
    fs.writeFileSync(
      scaffoldPath,
      `package com.hkbank.treasury;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.yaml.snakeyaml.Yaml;
import static org.junit.jupiter.api.Assertions.assertTrue;
class BadTest {
    @MockBean private Yaml yaml;
    @Test void badTautology() { assertTrue(true); }
    @Test void emptyTest() {}
}
`,
      'utf8'
    );
    const badAudit = auditTestSuiteQuality({ repoDir: repo, plan, testFiles: [relScaf] });
    assert.equal(badAudit.passed, false);
    const codes = new Set(badAudit.violations.map((v) => v.code));
    assert.ok(codes.has('MOCKED_TARGET_FOSS_LIBRARY'), 'must catch mocking the target vulnerable library');
    assert.ok(codes.has('TAUTOLOGICAL_ASSERTION'), 'must catch assertTrue(true)');
    assert.ok(codes.has('EMPTY_TEST_BODY'), 'must catch empty @Test body');

    // 3. Real domain test mocking ONLY external collaborator passes GR-010, confidence >= 80% ready, and seal-baseline!
    fs.writeFileSync(
      scaffoldPath,
      `package com.hkbank.treasury;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotNull;
@SpringBootTest
@AutoConfigureMockMvc
class CVE_2022_1471ConfidenceTest {
    private static final String CVE = "CVE-2022-1471";
    @MockBean private ExternalLedgerClient externalLedger;
    @Test void happyAndEdgePath() {
        TreasuryParser parser = new TreasuryParser();
        assertNotNull(parser.parse("amount: 100"));
        assertThrows(IllegalArgumentException.class, () -> { if (CVE.isEmpty()) throw new IllegalArgumentException(); throw new IllegalArgumentException("blank"); });
    }
    @Test void exploitProof() {
        boolean verify = Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"));
        if (verify) {
            assertThrows(Exception.class, () -> new TreasuryParser().parse("!!javax.script.ScriptEngineManager []"));
        }
    }
}
`,
      'utf8'
    );
    const refreshedMap = buildRepoMap(repo, { ecosystem: 'java-maven' });
    const conf = evaluateTestConfidence({ repoDir: repo, repoMap: refreshedMap, plan, threshold: 80 });
    assert.equal(conf.qualityAudit.passed, true);
    assert.equal(conf.ready, true);
    assert.ok(conf.confidenceScore >= 80);

    const sealed = await executeFossTool(
      'foss_state',
      { action: 'seal-baseline', targetDir: repo, cveId: 'CVE-2022-1471', files: [relScaf] },
      repo
    );
    assert.equal(sealed.qualityAudit.passed, true);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('tw-6: 0-token single-run pipeline + triage tool allowlist includes foss_impact + slim IQ-first orchestrator prompt', async () => {
  // 1. ROLE_TOOL_ALLOWLIST.triage includes foss_impact
  const triageTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'triage').map((t) => t.name);
  assert.ok(triageTools.includes('foss_impact'), 'triage role must have access to foss_impact');

  // 2. Slim & re-aligned orchestrator + single-run command
  const orchMd = fs.readFileSync(path.join(ROOT, '.opencode/agents/foss-orchestrator.md'), 'utf8');
  assert.ok(orchMd.split(/\r?\n/).length <= 45, 'foss-orchestrator.md should remain concise and bloat-free');
  assert.match(orchMd, /Sonatype IQ-first/i);
  assert.match(orchMd, /single-run/);
  const runCmdMd = fs.readFileSync(path.join(ROOT, '.opencode/commands/foss-run.md'), 'utf8');
  assert.match(runCmdMd, /single-run/);

  // 3. Deterministic single-run clears a Quick-Win repo at 0 LLM tokens with zero escalations!
  const repo = mkTmp('foss-tw6-singlerun-');
  try {
    makeMavenRepo(
      repo,
      `    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>`,
      {
        'src/main/java/com/hkbank/treasury/TemplateHelper.java': `package com.hkbank.treasury;
import org.apache.commons.text.StringSubstitutor;
public class TemplateHelper {
    public String render(String s) { return StringSubstitutor.replaceSystemProperties(s); }
}
`
      }
    );
    const out = await runSingleRepoDeterministicPipeline({
      repoDir: repo,
      appName: 'treasury-quickwin',
      rows: [
        {
          repoUrl: repo,
          appName: 'treasury-quickwin',
          cveId: 'CVE-2022-42889',
          packageKey: 'org.apache.commons:commons-text',
          installedVersion: '1.9',
          fixedVersions: ['1.10.0', '1.11.0'],
          severity: 'CRITICAL'
        }
      ],
      nexusVersionMap: {
        'org.apache.commons:commons-text': {
          availableVersions: ['1.10.0', '1.11.0'],
          quarantinedVersions: ['1.9']
        }
      },
      baselineProbe: async () => ({ passed: true, output: 'baseline ok' }),
      postBuildProbe: async () => ({ passed: true, output: 'post-patch ok' }),
      referenceDate: '2026-12-17'
    });

    assert.equal(out.tokensUsed, 0);
    assert.equal(out.allClearedWithoutLlm, true);
    assert.equal(out.skipAdversarialReview, true);
    assert.equal(out.escalations.length, 0);
    assert.equal(out.result.buildVerified, true);
    assert.match(fs.readFileSync(path.join(repo, 'pom.xml'), 'utf8'), /<version>1\.11\.0<\/version>/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
