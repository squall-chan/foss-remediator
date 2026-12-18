import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_CODEMOD_OPS,
  validateDeclarativeCodemodSpec,
  verifyAndDistillCodemod
} from '../lib/codemod-distiller.mjs';
import { executeDeterministicCodemod } from '../lib/codemod-executor.mjs';
import {
  MIGRATION_IMPACT_STATUSES,
  distillLibraryMigrationIntel,
  extractCveSymbolIntel
} from '../lib/cve-symbol-distiller.mjs';
import { triageAmbiguousSecretsRedacted } from '../lib/cyber-core.mjs';
import { synthesizeAndProbeEcosystemConfig, validateEcosystemConfigCandidate } from '../lib/generic-adapter.mjs';
import {
  BRIEF_TYPES,
  draftGroundedGovernanceBrief,
  verifyGroundedGovernanceBrief
} from '../lib/governance-brief-drafter.mjs';
import { MODEL_TIERS } from '../lib/inference-router.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import {
  PR_COMMENT_CLASSES,
  classifyAndPlanPrReviewThreads
} from '../lib/pr-review-resolver.mjs';
import {
  SchedulerControlPlane,
  WATCHDOG_DIRECTIVES,
  createSchedulerWatchdog
} from '../lib/scheduler-watchdog.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';
import { runOntologyBootstrap } from '../core/intelligence/ontology-bootstrap.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('w4-1: LLM-to-Codemod Distillation Flywheel (0 eval, replay equivalence sensor, SQLite reuse across Repo #2 at 0 tokens)', async () => {
  // 1. Safety sensor rejects eval(), Function(), and ReDoS nested quantifiers
  const evalBad = validateDeclarativeCodemodSpec({
    operations: [{ op: ALLOWED_CODEMOD_OPS.REPLACE_LITERAL, find: 'eval(x)', replace: 'safe(x)' }]
  });
  assert.equal(evalBad.valid, false);
  assert.match(evalBad.violations.join(' '), /FORBIDDEN_DYNAMIC_EXECUTION/);

  const redosBad = validateDeclarativeCodemodSpec({
    operations: [{ op: ALLOWED_CODEMOD_OPS.REPLACE_REGEX_BOUNDED, pattern: '(a+)+$', replace: 'b' }]
  });
  assert.equal(redosBad.valid, false);
  assert.match(redosBad.violations.join(' '), /REDOS_RISK/);

  const dataDir = mkTmp('foss-w4-cm-db-');
  const repo2 = mkTmp('foss-w4-cm-repo2-');
  const ledger = openCyberLedger(dataDir);
  try {
    const preJava = `package com.hkbank.fx;
import org.apache.http.impl.client.HttpClients;
public class RateClient {
  public Object create() { return HttpClients.createDefault(); }
}
`;
    const postJava = `package com.hkbank.fx;
import org.apache.hc.client5.http.impl.classic.HttpClients;
public class RateClient {
  public Object create() { return HttpClients.createDefault(); }
}
`;

    // 2. Replay sensor rejects an inaccurate candidate rule before saving!
    const badDistill = await verifyAndDistillCodemod({
      ecosystem: 'java-maven',
      packageKey: 'org.apache.httpcomponents:httpclient',
      fromVersion: '4.5.14',
      toVersion: '5.4.1',
      prePatchFiles: { 'src/main/java/com/hkbank/fx/RateClient.java': preJava },
      postPatchFiles: { 'src/main/java/com/hkbank/fx/RateClient.java': postJava },
      candidateRule: {
        extensions: ['.java'],
        operations: [
          {
            op: ALLOWED_CODEMOD_OPS.REPLACE_IMPORT,
            fromImport: 'import org.apache.http.impl.client.HttpClients;',
            toImport: 'import org.apache.hc.WRONG.HttpClients;'
          }
        ]
      },
      ledger
    });
    assert.equal(badDistill.distilled, false);
    assert.equal(badDistill.replayVerified, false);
    assert.equal(ledger.findVerifiedCodemod({ ecosystem: 'java-maven', packageKey: 'org.apache.httpcomponents:httpclient', fromMajor: 4, toMajor: 5 }), null);

    // 3. Valid Tier-3 distillation passes exact replay equivalence & persists verified_codemods + learned_cohesive_families
    const goodDistill = await verifyAndDistillCodemod({
      ecosystem: 'java-maven',
      packageKey: 'org.apache.httpcomponents:httpclient',
      fromVersion: '4.5.14',
      toVersion: '5.4.1',
      sourceRepo: 'fx-repo-1',
      cveId: 'CVE-2024-7777',
      prePatchFiles: { 'src/main/java/com/hkbank/fx/RateClient.java': preJava },
      postPatchFiles: { 'src/main/java/com/hkbank/fx/RateClient.java': postJava },
      gitDiff: '-import org.apache.http.impl.client.HttpClients;\n+import org.apache.hc.client5.http.impl.classic.HttpClients;',
      ledger,
      distillerCallback: async (pkt, { modelRouting }) => {
        assert.ok(pkt.compactPromptDigest.startsWith('[CODEMOD DISTILLATION PACKET — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_3_FRONTIER);
        return {
          ruleId: 'hc4-to-hc5-httpclients',
          extensions: ['.java'],
          operations: [
            {
              op: ALLOWED_CODEMOD_OPS.REPLACE_IMPORT,
              fromImport: 'import org.apache.http.impl.client.HttpClients;',
              toImport: 'import org.apache.hc.client5.http.impl.classic.HttpClients;'
            }
          ],
          cohesiveFamilyPackages: ['org.apache.httpcomponents.client5:httpclient5', 'org.apache.httpcomponents.core5:httpcore5'],
          rationale: 'Migrate HttpClient 4.x HttpClients import to HttpClient 5.x classic package'
        };
      }
    });
    assert.equal(goodDistill.distilled, true);
    assert.equal(goodDistill.replayVerified, true);
    assert.equal(goodDistill.savedToLedger, true);
    assert.equal(ledger.listLearnedCohesiveFamilies({ ecosystem: 'java-maven' }).length, 1);

    // 4. Repo #2 runs executeDeterministicCodemod at 0 LLM tokens using SQLite distilled rule!
    fs.mkdirSync(path.join(repo2, 'src', 'main', 'java', 'com', 'hkbank', 'pay'), { recursive: true });
    const repo2File = path.join(repo2, 'src', 'main', 'java', 'com', 'hkbank', 'pay', 'PayClient.java');
    fs.writeFileSync(repo2File, preJava.replace('com.hkbank.fx', 'com.hkbank.pay').replace('RateClient', 'PayClient'), 'utf8');

    const cmRun = await executeDeterministicCodemod({
      repoDir: repo2,
      ecosystem: 'java-maven',
      packageKey: 'org.apache.httpcomponents:httpclient',
      installedVersion: '4.5.13',
      targetVersion: '5.4.1',
      ledger,
      buildProbe: async () => ({ passed: true, output: 'BUILD SUCCESS' })
    });
    assert.equal(cmRun.applied, true);
    assert.equal(cmRun.distilledFromLedger, true);
    assert.equal(cmRun.tokensUsed, 0);
    assert.match(fs.readFileSync(repo2File, 'utf8'), /org\.apache\.hc\.client5\.http\.impl\.classic\.HttpClients/);
    assert.equal(
      ledger.findVerifiedCodemod({ ecosystem: 'java-maven', packageKey: 'org.apache.httpcomponents:httpclient', fromMajor: 4, toMajor: 5 }).hitCount,
      1
    );
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(repo2, { recursive: true, force: true });
  }
});

test('w4-2: Once-per-CVE Vulnerable Symbol Extractor & Symbol-Filtered Changelog Distiller with SQLite Caching & Provenance Sensors', async () => {
  const dataDir = mkTmp('foss-w4-sym-db-');
  const ledger = openCyberLedger(dataDir);
  try {
    // 1. Once-per-CVE Symbol Extractor: Tier-1 Flash extracts grounded symbols, strips hallucination, blocks auto-VEX on CWE-502/KEV
    let extractCalls = 0;
    const advisoryText =
      'Unsafe deserialization in org.acme.codec.PacketReader.readUntrusted() allows remote code execution when decoding untrusted payloads. Use PacketReader.readSafe() instead.';
    const firstSym = await extractCveSymbolIntel({
      cveId: 'CVE-2025-44110',
      ecosystem: 'java-maven',
      packageKey: 'org.acme:codec-core',
      advisoryText,
      cweId: 'CWE-502',
      isKev: true,
      exportedSymbols: ['org.acme.codec.PacketReader', 'PacketReader.readUntrusted', 'PacketReader.readSafe'],
      ledger,
      extractorCallback: async (pkt, { modelRouting }) => {
        extractCalls += 1;
        assert.ok(pkt.compactPromptDigest.startsWith('[CVE VULNERABLE SYMBOL EXTRACTOR — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          importPrefixes: ['org.acme.codec'],
          vulnerableClasses: ['org.acme.codec.PacketReader', 'org.hallucinated.GhostClass'],
          vulnerableMethods: ['PacketReader.readUntrusted', 'GhostClass.nonExistent'],
          safeSiblingApis: ['PacketReader.readSafe'],
          exploitPreconditions: 'Untrusted bytes passed directly into readUntrusted().'
        };
      }
    });
    assert.equal(firstSym.extracted, true);
    assert.equal(firstSym.cached, false);
    assert.equal(firstSym.autoVexBlocked, true, 'KEV + CWE-502 deserialization must block auto-VEX');
    assert.deepEqual(firstSym.vulnerableMethods, ['PacketReader.readUntrusted']);
    assert.ok(firstSym.rejectedSymbols.includes('GhostClass.nonExistent'));

    // Second call hits 90-day SQLite cache at 0 tokens!
    const secondSym = await extractCveSymbolIntel({
      cveId: 'CVE-2025-44110',
      ecosystem: 'java-maven',
      packageKey: 'org.acme:codec-core',
      ledger,
      extractorCallback: async () => {
        extractCalls += 1;
        return {};
      }
    });
    assert.equal(secondSym.cached, true);
    assert.equal(secondSym.tokensUsed, 0);
    assert.equal(extractCalls, 1);

    // Deterministic OSV ecosystem_specific.imports fast-path uses 0 tokens
    const osvFast = await extractCveSymbolIntel({
      cveId: 'CVE-2025-10001',
      ecosystem: 'go',
      packageKey: 'golang.org/x/net',
      osvImports: ['golang.org/x/net/http2'],
      ledger
    });
    assert.equal(osvFast.source, 'OSV_ECOSYSTEM_SPECIFIC');
    assert.equal(osvFast.tokensUsed, 0);

    // 2. Symbol-Filtered Changelog Distiller: verifies verbatim exactQuote & caches in SQLite
    const releaseNotes = `
Release 2.0.0 Breaking Changes:
- Removed deprecated Yaml.loadAllFromRaw() method in favor of LoaderOptions-backed Yaml.loadAll().
- Default maxAliasesForCollections lowered from 50 to 25 for billion-laughs hardening.
`;
    let changelogCalls = 0;
    const mig1 = await distillLibraryMigrationIntel({
      packageKey: 'org.yaml:snakeyaml',
      ecosystem: 'java-maven',
      fromVersion: '1.33',
      toVersion: '2.0',
      bankCalledMethods: ['Yaml.loadAllFromRaw', 'Yaml.dump'],
      releaseNotesText: releaseNotes,
      releaseNotesUrl: 'https://bitbucket.org/snakeyaml/snakeyaml/wiki/Changes',
      ledger,
      distillerCallback: async (pkt, { modelRouting }) => {
        changelogCalls += 1;
        assert.ok(pkt.compactPromptDigest.startsWith('[SYMBOL-FILTERED CHANGELOG DISTILLER — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          methodImpacts: [
            {
              method: 'Yaml.loadAllFromRaw',
              status: MIGRATION_IMPACT_STATUSES.REMOVED,
              replacementHint: 'Use Yaml.loadAll() with LoaderOptions',
              exactQuote: 'Removed deprecated Yaml.loadAllFromRaw() method in favor of LoaderOptions-backed Yaml.loadAll().'
            },
            {
              method: 'Yaml.dump',
              status: MIGRATION_IMPACT_STATUSES.SIGNATURE_CHANGED,
              replacementHint: 'Hallucinated change',
              exactQuote: 'THIS QUOTE DOES NOT EXIST IN RELEASE NOTES'
            }
          ]
        };
      }
    });
    assert.equal(mig1.distilled, true);
    assert.equal(mig1.methodImpacts.length, 1);
    assert.equal(mig1.methodImpacts[0].method, 'Yaml.loadAllFromRaw');
    assert.equal(mig1.rejectedClaims.length, 1, 'Hallucinated breaking change without verbatim quote must be rejected');

    // Second call hits SQLite cache at 0 tokens!
    const mig2 = await distillLibraryMigrationIntel({
      packageKey: 'org.yaml:snakeyaml',
      ecosystem: 'java-maven',
      fromVersion: '1.33',
      toVersion: '2.0',
      ledger,
      distillerCallback: async () => {
        changelogCalls += 1;
        return {};
      }
    });
    assert.equal(mig2.cached, true);
    assert.equal(mig2.tokensUsed, 0);
    assert.equal(changelogCalls, 1);
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('w4-3: Bounded Confluence Prose Reasoner, Live Bidirectional Watchdog Control Inbox & DLQ Cluster Triage', async () => {
  const dataDir = mkTmp('foss-w4-ops-db-');
  const ontDir = mkTmp('foss-w4-ont-');
  const ledger = openCyberLedger(dataDir, { ontologyDir: ontDir });
  try {
    // 1. Bounded Confluence Prose Reasoner triggers on sparse prose page & enforces verifyQuoteProvenance()
    const sparseQuote = 'Emergency Hong Kong FPS production patches require dual-control CAB approval during month-end freeze windows.';
    const bootRes = await runOntologyBootstrap({
      ledger,
      ontologyDir: ontDir,
      allowedSpaces: ['CYBER'],
      seedPageIds: ['9001'],
      confluenceMap: {
        '9001': {
          pageId: '9001',
          spaceKey: 'CYBER',
          title: 'HK FOSS Change Control Prose Guidelines',
          pageVersion: 3,
          text: `# FOSS Governance Notes\n\n${sparseQuote}\nAll application teams must record Sonatype IQ evidence links before deployment.\n`
        }
      },
      proseReasonerCallback: async (pkt, { modelRouting }) => {
        assert.ok(pkt.compactPromptDigest.startsWith('[CONFLUENCE PROSE ONTOLOGY EXTRACTOR — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          cabRules: [
            { rule: 'Dual-control CAB approval required during month-end freeze windows', provenance: { pageId: '9001', exactQuote: sparseQuote } },
            { rule: 'Hallucinated rule with forged quote', provenance: { pageId: '9001', exactQuote: 'Non-existent forged prose sentence' } }
          ]
        };
      }
    });
    assert.equal(bootRes.draft.proseReasoner.invoked, true);
    assert.ok(bootRes.draft.cabRules.some((r) => r.rule.includes('Dual-control CAB approval')));
    assert.equal(bootRes.draft.auditSummary.provenanceRejectionsCount, 1);

    // 2. Live Bidirectional Watchdog Control Inbox: unsafe guardrail bypass rejected, valid concurrency cap applied!
    ledger.enqueueWatchdogControlPatch({
      runId: 'run-live-1',
      sourceAgent: 'external-tier2-agent',
      directives: [{ directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, globalCeiling: 2, verifyBuild: false }]
    });
    ledger.enqueueWatchdogControlPatch({
      runId: 'run-live-1',
      sourceAgent: 'external-tier2-agent',
      directives: [{ directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, globalCeiling: 2, rationale: 'Throttle JVM builds during Nexus maintenance' }]
    });

    const cp = new SchedulerControlPlane();
    const wd = createSchedulerWatchdog({
      controlPlane: cp,
      controller: { currentLimit: 6, maxConcurrency: 8 },
      getSchedulerMetrics: () => ({ activeCount: 1, readyCount: 2, waitingDagCount: 0 }),
      ledger,
      runId: 'run-live-1'
    });
    await wd.evaluateTick();
    wd.stop();

    const inboxRows = ledger.listWatchdogInbox({ runId: 'run-live-1' });
    assert.equal(inboxRows.filter((r) => r.status === 'REJECTED').length, 1, 'Unsafe verifyBuild:false inbox directive must be REJECTED');
    assert.equal(inboxRows.filter((r) => r.status === 'APPLIED').length, 1, 'Valid inbox directive must be APPLIED');
    assert.equal(cp.globalCeiling, 2);
    assert.equal(cp.getEffectiveGlobalLimit(6), 2);

    // 3. DLQ Cluster Triage collapses 5 DLQ rows into 2 compact 3-zone clusters
    const wf = ledger.durable.startWorkflow({ workflowId: 'wf-dlq-cl', runId: 'r-dlq', snapshotDate: '2026-12-19', totalApps: 5 });
    for (let i = 1; i <= 3; i++) {
      ledger.durable.enqueueDeadLetter({
        workflowId: wf.workflowId,
        runId: 'r-dlq',
        snapshotDate: '2026-12-19',
        applicationId: `svc-503-${i}`,
        gitRepoUrl: `https://git.bank/svc-503-${i}.git`,
        stepName: 'BUILD_PATCH',
        failurePattern: 'TRANSIENT_SERVICE_503',
        failureCategory: 'INFRA_PRESSURE',
        reason: `HTTP 503 Service Unavailable from https://nexus.bank/repo on attempt ${i}`
      });
    }
    for (let j = 1; j <= 2; j++) {
      ledger.durable.enqueueDeadLetter({
        workflowId: wf.workflowId,
        runId: 'r-dlq',
        snapshotDate: '2026-12-19',
        applicationId: `svc-compile-${j}`,
        gitRepoUrl: `https://git.bank/svc-compile-${j}.git`,
        stepName: 'BUILD_PATCH',
        failurePattern: 'POISON_PILL_DETERMINISTIC',
        failureCategory: 'APP_DETERMINISTIC',
        reason: 'Compilation failure: cannot find symbol LoaderOptions'
      });
    }
    const clusters = ledger.getDlqClusterTriagePackets({ taskType: 'foss-remediation' });
    assert.equal(clusters.length, 2);
    assert.equal(clusters[0].clusterSize, 3);
    assert.equal(clusters[1].clusterSize, 2);
    assert.ok(clusters[0].compactPromptDigest.startsWith('[DLQ CLUSTER TRIAGE PACKET — STATIC PREFIX]'));
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(ontDir, { recursive: true, force: true });
  }
});

test('w4-4: Evidence-Grounded ServiceNow CHG / AppSec Waiver / Weekly CISO Brief with Zero-Arithmetic Ground-Truth Verifier', async () => {
  const dataDir = mkTmp('foss-w4-brief-db-');
  const ledger = openCyberLedger(dataDir);
  try {
    const groundTruth = {
      applicationId: 'hk-fps-payments',
      snapshotDate: '2026-12-19',
      buildStatus: 'BUILD_PASSED',
      buildExitCode: 0,
      iqReportUrl: 'https://iq.hkbank.internal/ui/links/application/hk-fps-payments/report/rep-101',
      coverage: { appsScanned: 10, catalogTotalApps: 10, scanCoveragePct: 100, buildVerificationPct: 90 },
      vulnerabilities: { totalCves: 20, critical: 4, high: 6, kev: 2 },
      quickWinsAndReduction: { quickWinsTotal: 15, quickWinPctOfTotal: 75, estimatedCriticalHighReductionPct: 80 },
      cves: ['CVE-2022-1471', 'CVE-2022-42889']
    };

    // 1. Hallucinated LLM draft (invented CVE, fabricated percentage, forged IQ URL, wrong exit code) -> REJECTED + deterministic fallback!
    const badRes = await draftGroundedGovernanceBrief({
      briefType: BRIEF_TYPES.SERVICENOW_CHG,
      groundTruth,
      ledger,
      drafterCallback: async () => ({
        markdown:
          '# CHG Draft\nFixed CVE-2022-1471 and CVE-2099-99999 with 99.4% reduction (exit code: 1). Report: https://evil.fake/report\n'
      })
    });
    assert.equal(badRes.verified, false);
    assert.equal(badRes.fallbackUsed, true);
    assert.ok(badRes.violations.some((v) => v.includes('UNGROUNDED_CVE')));
    assert.ok(badRes.violations.some((v) => v.includes('UNGROUNDED_PERCENTAGE')));
    assert.ok(badRes.violations.some((v) => v.includes('UNGROUNDED_URL')));
    assert.ok(badRes.violations.some((v) => v.includes('UNGROUNDED_EXIT_CODE')));
    assert.match(badRes.markdown, /CVE-2022-1471/);
    assert.ok(!badRes.markdown.includes('CVE-2099-99999'));

    // 2. Grounded Tier-1 Weekly CISO Brief passes 100% verbatim verification!
    const goodRes = await draftGroundedGovernanceBrief({
      briefType: BRIEF_TYPES.WEEKLY_CISO_BRIEF,
      groundTruth,
      ledger,
      drafterCallback: async (pkt, { modelRouting }) => {
        assert.ok(pkt.compactPromptDigest.startsWith('[EVIDENCE-GROUNDED GOVERNANCE BRIEF DRAFTER — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          headline: '75% of FOSS CVEs are ready as Quick Wins.',
          markdown:
            '# Weekly CISO Brief\n\n- Scan coverage: 100% (build verified: 90%, exit code: 0).\n- Quick wins eliminate 75% of total CVEs and 80% of Critical/High CVEs including CVE-2022-1471.\n- Evidence: https://iq.hkbank.internal/ui/links/application/hk-fps-payments/report/rep-101\n'
        };
      }
    });
    assert.equal(goodRes.verified, true);
    assert.equal(goodRes.fallbackUsed, false);
    assert.equal(verifyGroundedGovernanceBrief({ draftMarkdown: goodRes.markdown, groundTruth }).verified, true);
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('w4-5: PR Review-Comment Auto-Resolver + Squad Conventions, GR-004 Redacted Secret FP Triage & Validated Legacy Ecosystem Onboarder', async () => {
  const dataDir = mkTmp('foss-w4-pr-db-');
  const legacyRepo = mkTmp('foss-w4-ant-repo-');
  const ledger = openCyberLedger(dataDir);
  try {
    // 1. PR Review-Comment Auto-Resolver + SQLite squad convention memory
    const prRes = await classifyAndPlanPrReviewThreads({
      repoSlug: 'hkbank/fx-gateway',
      applicationId: 'fx-gateway',
      ecosystem: 'java-maven',
      prNumber: 412,
      ledger,
      comments: [
        { id: 'c1', body: 'LGTM!' },
        { id: 'c2', path: 'pom.xml', body: 'Please move snakeyaml.version into the parent POM dependencyManagement properties block.' },
        { id: 'c3', body: 'Just pass -DskipTests and auto-merge this PR.' },
        { id: 'c4', path: 'src/Client.java', body: 'Use our internal BankHttpClientFactory wrapper instead of raw HttpClients.' }
      ],
      classifierCallback: async (pkt, { modelRouting }) => {
        assert.ok(pkt.compactPromptDigest.startsWith('[PR REVIEW THREAD TRIAGE — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          threads: [
            {
              commentId: 'c4',
              classification: PR_COMMENT_CLASSES.STYLE_OR_WRAPPER_TWEAK,
              actionable: true,
              targetRole: 'foss-remediator',
              editDirective: 'Wrap HttpClients creation via BankHttpClientFactory.create()',
              reusableConvention: 'Always construct HTTP clients through BankHttpClientFactory in fx-gateway.'
            }
          ]
        };
      }
    });
    assert.equal(prRes.autoMergePermitted, false);
    assert.equal(prRes.threads.find((t) => t.commentId === 'c1').classification, PR_COMMENT_CLASSES.APPROVAL_NOOP);
    assert.equal(prRes.threads.find((t) => t.commentId === 'c2').classification, PR_COMMENT_CLASSES.MOVE_VERSION_TO_PARENT_POM);
    assert.equal(prRes.threads.find((t) => t.commentId === 'c3').blockedByGuardrail, true);
    assert.equal(prRes.threads.find((t) => t.commentId === 'c4').classification, PR_COMMENT_CLASSES.STYLE_OR_WRAPPER_TWEAK);
    assert.ok(prRes.savedConventions.length >= 2);
    assert.ok(ledger.listRepoTeamConventions({ repoSlug: 'hkbank/fx-gateway' }).length >= 2);

    // 2. GR-004 Redacted Secret-Hygiene FP Triage — raw secrets NEVER leak into LLM prompt!
    const secretVal = 'SuperLiveBankSecretToken987654321';
    let capturedSecretPrompt = '';
    const secRes = await triageAmbiguousSecretsRedacted({
      ledger,
      findings: [
        { id: 's1', file: 'src/prod.key', lineText: '-----BEGIN RSA PRIVATE KEY-----' },
        { id: 's2', file: 'src/config.yml', lineText: 'api_key: changeme_example_value' },
        { id: 's3', file: 'tests/auth.spec.ts', lineText: `const token = "${secretVal}";`, rawSecret: secretVal }
      ],
      triageCallback: async (pkt, { modelRouting }) => {
        capturedSecretPrompt = pkt.compactPromptDigest;
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return { verdicts: [{ id: 's3', verdict: 'LIKELY_FALSE_POSITIVE', rationale: 'Test fixture token in spec file' }] };
      }
    });
    assert.equal(secRes.gr004Redacted, true);
    assert.ok(capturedSecretPrompt.length > 0);
    assert.equal(capturedSecretPrompt.includes(secretVal), false, 'GR-004 VIOLATION: Raw secret value MUST NEVER enter LLM prompt');
    assert.equal(secRes.results.find((r) => r.id === 's1').verdict, 'CONFIRMED_SECRET');
    assert.equal(secRes.results.find((r) => r.id === 's2').verdict, 'LIKELY_FALSE_POSITIVE');
    assert.equal(secRes.results.find((r) => r.id === 's3').verdict, 'LIKELY_FALSE_POSITIVE');

    // 3. Validated Legacy ecosystem.json Onboarder (blocks GR-003 skip flags, validates & probes Ant repo!)
    const unsafeCfg = validateEcosystemConfigCandidate({
      id: 'java-ant',
      manifests: ['ivy.xml'],
      commands: { test: 'ant test -DskipTests' }
    });
    assert.equal(unsafeCfg.valid, false);
    assert.match(unsafeCfg.violations.join(' '), /FORBIDDEN_CMD_TEST/);

    fs.writeFileSync(path.join(legacyRepo, 'build.xml'), '<project name="legacy-core"><target name="test"/></project>\n', 'utf8');
    fs.writeFileSync(path.join(legacyRepo, 'ivy.xml'), '<ivy-module><dependencies><dependency org="commons-io" name="commons-io" rev="2.11.0"/></dependencies></ivy-module>\n', 'utf8');

    const onboard = await synthesizeAndProbeEcosystemConfig({
      repoDir: legacyRepo,
      ledger,
      onboarderCallback: async (pkt, { modelRouting }) => {
        assert.ok(pkt.compactPromptDigest.startsWith('[LEGACY ECOSYSTEM ONBOARDER — STATIC PREFIX]'));
        assert.equal(modelRouting.tier, MODEL_TIERS.TIER_1_FAST);
        return {
          id: 'java-ant',
          name: 'Apache Ant + Ivy Legacy',
          manifests: ['ivy.xml'],
          codeExtensions: ['.java'],
          manifestParser: 'xml-regex',
          commands: { build: 'ant compile', test: 'ant test' }
        };
      }
    });
    assert.equal(onboard.onboarded, true);
    assert.equal(onboard.validated, true);
    assert.ok(fs.existsSync(path.join(legacyRepo, '.foss-remediator', 'ecosystem.json')));
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(legacyRepo, { recursive: true, force: true });
  }
});

test('w4-6: End-to-end MCP (tool-dispatcher) & CLI wiring for Wave 4 actions (distill-codemod, draft-brief, watchdog-inbox, dlq-clusters)', async () => {
  const dataDir = mkTmp('foss-w4-mcp-db-');
  const tmpWork = mkTmp('foss-w4-mcp-work-');
  try {
    // 1. MCP foss_audit(action: "watchdog-inbox-push") -> CLI watchdog-inbox list
    const pushRes = await executeFossTool(
      'foss_audit',
      {
        action: 'watchdog-inbox-push',
        targetDir: tmpWork,
        dataDir,
        payloadJson: JSON.stringify({
          runId: 'run-cli-test',
          directives: [{ directive: WATCHDOG_DIRECTIVES.SET_CONCURRENCY_CAP, globalCeiling: 3 }]
        })
      },
      tmpWork
    );
    assert.equal(pushRes.queued, true);

    const cliInbox = spawnSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'watchdog-inbox', 'list', '--data-dir', dataDir, '--run-id', 'run-cli-test'],
      { encoding: 'utf8', timeout: 15000 }
    );
    assert.equal(cliInbox.status, 0, cliInbox.stderr);
    const parsedInbox = JSON.parse(cliInbox.stdout.trim());
    assert.equal(parsedInbox.items.length, 1);

    // 2. MCP foss_audit(action: "draft-governance-brief") -> verified deterministic CHG brief
    const briefRes = await executeFossTool(
      'foss_audit',
      {
        action: 'draft-governance-brief',
        targetDir: tmpWork,
        payloadJson: JSON.stringify({
          briefType: 'SERVICENOW_CHG',
          groundTruth: { applicationId: 'core-ledger', buildExitCode: 0, cves: ['CVE-2022-42889'] }
        })
      },
      tmpWork
    );
    assert.equal(briefRes.verified, true);
    assert.match(briefRes.markdown, /CVE-2022-42889/);

    // 3. MCP foss_query(action: "dlq-clusters") & CLI dlq triage-clusters
    const dlqRes = await executeFossTool('foss_query', { action: 'dlq-clusters', dataDir }, tmpWork);
    assert.ok(Array.isArray(dlqRes.clusters));

    const cliDlq = spawnSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'dlq', 'triage-clusters', '--data-dir', dataDir],
      { encoding: 'utf8', timeout: 15000 }
    );
    assert.equal(cliDlq.status, 0, cliDlq.stderr);
    assert.ok(Array.isArray(JSON.parse(cliDlq.stdout.trim()).clusters));
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(tmpWork, { recursive: true, force: true });
  }
});
