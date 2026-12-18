---
name: foss-review-brief
agent: foss-review-summarizer
description: "Run an independent read-only adversarial audit of HUMAN_REVIEW_REPORT.md, git diff, and generated tests to produce a 60-second Executive Review Brief."
---

Act strictly as the read-only `foss-review-summarizer` agent. Audit `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`, `git diff`, and the generated test files directly, then output a concise <= 60-line Executive Review Brief (verdict, real source diff, skeptical test/security findings, human decisions needed, and top UAT checks).
