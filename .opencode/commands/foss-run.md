---
description: Run the complete end-to-end minimal-impact FOSS remediation workflow on a target repository (Computation-First, Inference-on-Top).
agent: foss-orchestrator
---

Execute minimal-impact remediation on `$ARGUMENTS` using the **Computation-First, Inference-on-Top** flow:
1. **0-Token Deterministic Pass First:** Run `foss_sca` (`action: "single-run"`) (or `node harness/cli.mjs single-run --target $ARGUMENTS`) to execute Phase 0 SDLC context, Phase 1 repo-map/reachability/IQ-first + Nexus minor-ladder triage, Pass 1/2 BOM waves, Track A/B/C Quick Wins, mandatory native build + 4-stage best-effort build recovery, and HKMA evidence bundling in **one deterministic pass**.
2. **Exit Early When Cleared:** If `allClearedWithoutLlm: true` and `skipAdversarialReview: true`, stop immediately and present the verified diff summary, evidence paths, and HITL approval checklist (0 subagent LLM calls needed).
3. **Bounded Inferential Escalations ONLY:** For each item in `escalations[]`:
   - `BUILD_FAILURE_RECOVERY` / `ISOLATED_POISON_PILL_CVE` -> delegate to `@foss-remediator` with `BUILD_FAILURE_PACKET.json` (<= 3 policy-fenced hypotheses using ONLY verified Nexus minor versions).
   - `TRACK_D_TEST_AND_MIGRATION` / `TRACK_E_ARCHITECTURAL_DECISION`:
     - Optional Layer 3.5 Semantic Reachability Triage on ambiguous findings using `REACHABILITY_TRIAGE_PACKET.json` (verbatim quotes required; never auto-closes OpenVEX; confirmed attack paths feed directly into test synthesis).
     - For Track E, enrich proposal with bespoke side-by-side before/after snippets & gotchas using `TRACK_E_BLUEPRINT_PACKET.json` (paused under `GR-008`).
     - Delegate to `@foss-test-architect` using **`test-synthesis-context.json`** (call-site slices + real repo test exemplar + `GR-010` + real baseline test pass -> `seal-baseline`), then `@foss-remediator` (try `foss_audit` `action: "codemod"` before bespoke edits).
4. **Selective Adversarial Review:** Invoke `@foss-review-summarizer` ONLY when `skipAdversarialReview: false` (Track D/E, build failure, or `blastScore > 4`), then stop at Phase 6 for HITL sign-off.
