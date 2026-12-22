---
description: Run an independent read-only adversarial review over remediation reports, git diff, build logs, and generated test files to emit a 1-page executive review brief.
agent: foss-review-summarizer
---

Delegate to the read-only **`@foss-review-summarizer`** agent to independently audit the remediation reports, `git diff`, build logs (`tier-*-build.log`), `.foss-remediator/baseline-seal.sha256`, and all generated test files for `$ARGUMENTS`, then output a concise 1-page Executive Review Brief (verdict, real source diff, skeptical test-quality & 6-tag comment findings, human decisions needed, and UAT checks).
