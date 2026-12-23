---
description: Run an independent read-only adversarial review backed by lite-gate.mjs read-only checks over git diff, build logs, parent POMs, external-fix provenance, and generated test files across CI-GATE-01..09 to emit a 1-page executive review brief.
agent: foss-review-summarizer
---

Delegate to the read-only **`@foss-review-summarizer`** agent to independently run `node .opencode/skills/foss-remediator/scripts/lite-gate.mjs` read-only checks (`verify-seal`, `audit-tests`, `check-blast`) AND inspect the remediation reports, `git diff`, build logs (`tier-*-build.log`), Maven parent/BOM changes, external-fix record-only provenance, and generated test files for `$ARGUMENTS` across `CI-GATE-01`..`CI-GATE-09`, then output a concise 1-page Executive Review Brief (verdict, real source diff per tier, skeptical test-quality & 6-tag comment findings, human decisions needed, and mandatory UAT + local verification commands).
