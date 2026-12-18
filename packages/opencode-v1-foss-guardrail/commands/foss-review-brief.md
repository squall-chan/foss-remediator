---
description: Run an independent read-only review agent over HUMAN_REVIEW_REPORT.md, git diff, and generated tests to produce a 1-page executive brief for fast human sign-off.
agent: foss-review-summarizer
---

Delegate to the read-only `foss-review-summarizer` agent to independently audit `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`, `git diff`, and all generated test files, then output a concise 1-page Executive Review Brief (verdict, real source diff, skeptical test-quality findings, human decisions needed, and UAT checks).
