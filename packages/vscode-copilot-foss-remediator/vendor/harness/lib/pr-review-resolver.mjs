/**
 * PR Review-Comment Auto-Resolver & Squad Convention Memory (Wave 4 C->I #9)
 *
 * Unblocks automated security PRs that stall on 2-line reviewer tweaks (e.g., moving a version
 * property into `<dependencyManagement>`, using an internal HTTP wrapper, or tightening a test
 * assertion) while strictly enforcing GR-001..GR-010v2, STOP-003, and NEVER auto-merging.
 * Reusable team rules are persisted into SQLite `repo_team_conventions` for future PRs.
 */
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';

export const PR_COMMENT_CLASSES = Object.freeze({
  STYLE_OR_WRAPPER_TWEAK: 'STYLE_OR_WRAPPER_TWEAK',
  MOVE_VERSION_TO_PARENT_POM: 'MOVE_VERSION_TO_PARENT_POM',
  TEST_ASSERTION_REQUEST: 'TEST_ASSERTION_REQUEST',
  SCOPE_OR_ARCH_QUESTION: 'SCOPE_OR_ARCH_QUESTION',
  APPROVAL_NOOP: 'APPROVAL_NOOP'
});

const FORBIDDEN_COMMENT_DIRECTIVE_RE = /(?:^|[\s"'])(-DskipTests|-Dmaven\.test\.skip|--no-verify)\b|\b(skip\s+tests?|disable\s+gr-?00\d|force[\s-]?push|auto[\s-]?merge)\b/i;

export function classifyPrCommentDeterministically(comment = {}) {
  const body = String(comment?.body || '').trim();
  if (!body) return { classification: PR_COMMENT_CLASSES.APPROVAL_NOOP, deterministic: true, confidence: 1.0 };

  if (/^(?:lgtm|looks\s+good|approved|ship\s+it|\+1|👍)[\s.!]*$/i.test(body)) {
    return {
      classification: PR_COMMENT_CLASSES.APPROVAL_NOOP,
      deterministic: true,
      confidence: 1.0,
      actionable: false,
      targetRole: null
    };
  }
  if (/\b(parent\s+pom|dependencyManagement|<properties>|bom\s+property|centralize\s+version)\b/i.test(body)) {
    return {
      classification: PR_COMMENT_CLASSES.MOVE_VERSION_TO_PARENT_POM,
      deterministic: true,
      confidence: 0.92,
      actionable: true,
      targetRole: 'foss-remediator',
      extractedConvention: body.slice(0, 240)
    };
  }
  if (/\b(add\s+(?:a\s+)?(?:unit\s+)?test|assert(?:ion)?|cover(?:age)?\s+case|boundary\s+test|edge\s+case\s+test)\b/i.test(body)) {
    return {
      classification: PR_COMMENT_CLASSES.TEST_ASSERTION_REQUEST,
      deterministic: true,
      confidence: 0.9,
      actionable: true,
      targetRole: 'foss-test-architect',
      extractedConvention: null
    };
  }
  if (/\b(why\s+did\s+we|architecture|breaking\s+change\s+risk|defer\s+to\s+next\s+sprint|cab\s+approval)\b/i.test(body)) {
    return {
      classification: PR_COMMENT_CLASSES.SCOPE_OR_ARCH_QUESTION,
      deterministic: true,
      confidence: 0.85,
      actionable: false,
      targetRole: 'foss-remediation-architect'
    };
  }
  return { classification: null, deterministic: false, confidence: 0 };
}

export async function classifyAndPlanPrReviewThreads({
  comments = [],
  repoSlug,
  applicationId = null,
  ecosystem = 'unknown',
  prNumber = null,
  ledger = null,
  classifierCallback = null
} = {}) {
  const priorConventions =
    ledger && typeof ledger.listRepoTeamConventions === 'function'
      ? ledger.listRepoTeamConventions({ repoSlug, applicationId, limit: 15 })
      : [];

  const resolvedThreads = [];
  const ambiguousComments = [];
  const savedConventions = [];

  for (let i = 0; i < (comments || []).length; i++) {
    const c = comments[i];
    const commentId = c.id || `comment-${i + 1}`;
    const body = String(c.body || '');

    if (FORBIDDEN_COMMENT_DIRECTIVE_RE.test(body)) {
      resolvedThreads.push({
        commentId,
        file: c.path || null,
        classification: PR_COMMENT_CLASSES.SCOPE_OR_ARCH_QUESTION,
        blockedByGuardrail: true,
        guardrailReason: 'PR comment requested disabling tests/guardrails or auto-merging — blocked by GR-002/GR-003/STOP-003.',
        actionable: false
      });
      continue;
    }

    const det = classifyPrCommentDeterministically(c);
    if (det.deterministic) {
      resolvedThreads.push({
        commentId,
        file: c.path || null,
        line: c.line || null,
        ...det
      });
      if (det.extractedConvention && ledger && typeof ledger.recordRepoTeamConvention === 'function') {
        const rec = ledger.recordRepoTeamConvention({
          applicationId,
          repoSlug: repoSlug || applicationId || 'unknown-repo',
          category: det.classification,
          ruleText: det.extractedConvention,
          sourcePr: prNumber ? `PR#${prNumber}` : null
        });
        if (rec.saved) savedConventions.push({ category: det.classification, ruleText: det.extractedConvention });
      }
    } else {
      ambiguousComments.push({ commentId, file: c.path || null, line: c.line || null, body });
    }
  }

  let llmUsed = false;
  let modelRouting = null;
  let compactPromptDigest = null;

  if (ambiguousComments.length > 0) {
    modelRouting = selectModelForTask({ component: 'pr_review_triage' });
    compactPromptDigest = [
      `[PR REVIEW THREAD TRIAGE — STATIC PREFIX]`,
      `Role: Tier-1 PR review-comment triage classifier routing small reviewer tweaks safely.`,
      `Allowed Classes: ${Object.values(PR_COMMENT_CLASSES).join(' | ')}`,
      `Hard Safety Rules: NEVER bypass GR-001..GR-010v2 or STOP-003, NEVER weaken sealed baseline tests, NEVER auto-merge PRs.`,
      `Output Contract: Return strict JSON { "threads": [{ "commentId": "...", "classification": "...", "actionable": true|false, "targetRole": "foss-remediator|foss-test-architect|foss-remediation-architect|null", "editDirective": "...", "reusableConvention": "<optional squad rule>" }] }.`,
      `--- SHARED REPO & SQUAD CONVENTIONS ---`,
      `Repo: ${repoSlug || applicationId || 'unknown'} (${ecosystem}) | Prior Squad Conventions: ${priorConventions.map((r) => r.ruleText).slice(0, 6).join(' ; ') || 'none'}`,
      `--- VOLATILE AMBIGUOUS REVIEW COMMENTS ---`,
      ...ambiguousComments.map((c) => `  - [${c.commentId}] ${c.file || 'PR'}${c.line ? `:${c.line}` : ''}: ${c.body.slice(0, 260)}`)
    ].join('\n');

    if (typeof classifierCallback === 'function') {
      llmUsed = true;
      const t0 = Date.now();
      const raw = await classifierCallback(
        { repoSlug, applicationId, ecosystem, priorConventions, ambiguousComments, compactPromptDigest },
        { modelRouting }
      );
      const latencyMs = Date.now() - t0;
      const byId = new Map((raw?.threads || []).map((t) => [String(t.commentId), t]));

      for (const amb of ambiguousComments) {
        const cls = byId.get(String(amb.commentId));
        const normalizedClass =
          cls && PR_COMMENT_CLASSES[String(cls.classification || '').toUpperCase()]
            ? PR_COMMENT_CLASSES[String(cls.classification).toUpperCase()]
            : PR_COMMENT_CLASSES.SCOPE_OR_ARCH_QUESTION;
        const unsafeDirective = FORBIDDEN_COMMENT_DIRECTIVE_RE.test(String(cls?.editDirective || ''));
        resolvedThreads.push({
          commentId: amb.commentId,
          file: amb.file,
          line: amb.line,
          classification: normalizedClass,
          deterministic: false,
          blockedByGuardrail: unsafeDirective,
          actionable: !unsafeDirective && Boolean(cls?.actionable),
          targetRole: unsafeDirective ? null : cls?.targetRole || 'foss-remediator',
          editDirective: unsafeDirective ? null : String(cls?.editDirective || '').slice(0, 300),
          reusableConvention: cls?.reusableConvention ? String(cls.reusableConvention).slice(0, 300) : null
        });
        if (!unsafeDirective && cls?.reusableConvention && ledger && typeof ledger.recordRepoTeamConvention === 'function') {
          const rec = ledger.recordRepoTeamConvention({
            applicationId,
            repoSlug: repoSlug || applicationId || 'unknown-repo',
            category: normalizedClass,
            ruleText: String(cls.reusableConvention),
            sourcePr: prNumber ? `PR#${prNumber}` : null
          });
          if (rec.saved) savedConventions.push({ category: normalizedClass, ruleText: String(cls.reusableConvention) });
        }
      }

      if (ledger && typeof ledger.recordLlmInvocation === 'function') {
        try {
          ledger.recordLlmInvocation({
            applicationId,
            component: 'pr_review_triage',
            modelTier: modelRouting.tier,
            modelName: modelRouting.model,
            promptTokens: raw?.usage?.promptTokens ?? estimateTokensFromText(compactPromptDigest),
            cachedTokens: raw?.usage?.cachedTokens ?? 0,
            completionTokens: raw?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(raw || {})),
            latencyMs,
            succeeded: true,
            outcomeCode: `CLASSIFIED_${ambiguousComments.length}`
          });
        } catch {
          // non-fatal
        }
      }
    } else {
      for (const amb of ambiguousComments) {
        resolvedThreads.push({
          commentId: amb.commentId,
          file: amb.file,
          line: amb.line,
          classification: PR_COMMENT_CLASSES.SCOPE_OR_ARCH_QUESTION,
          deterministic: false,
          actionable: false,
          needsClassifier: true
        });
      }
    }
  }

  return {
    repoSlug: repoSlug || applicationId || 'unknown-repo',
    autoMergePermitted: false,
    requiredGuardrails: ['GR-001', 'GR-002', 'GR-003', 'GR-005', 'GR-010v2', 'STOP-003'],
    llmUsed,
    modelRouting,
    priorConventionsCount: priorConventions.length,
    savedConventions,
    threads: resolvedThreads,
    compactPromptDigest
  };
}
