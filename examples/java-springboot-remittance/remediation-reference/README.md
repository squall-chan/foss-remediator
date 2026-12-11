# Remediation Reference — HK Cross-Border Remittance & FX Fee Service

This directory intentionally preserves the **vulnerable naive-MVC baseline** in `src/` and `pom.xml` so engineers can run OpenCode (`/foss-batch examples/sample-ci-scan-report.csv` or `/foss-run examples/java-springboot-remittance`) hands-on.

## Automated End-to-End Verification
From the repository root, run:
```bash
npm run demo
```
`harness/run-java-demo.mjs` clones this example into an isolated temp directory and proves all 5 remediation tracks end-to-end on real JDK 17 + Maven:
1. **Track A (`CVE-2021-29425`, `commons-io:2.6`)** — `FilenameUtils.normalize` unreachable → OpenVEX v0.2.0 (`not_affected`), 0 edits.
2. **Track B (`CVE-2015-7501`, `commons-collections:3.2.1`)** — Dead dependency → Baseline lock + Safe removal.
3. **Track C (`CVE-2022-42889`, `commons-text:1.9 -> 1.12.0`)** — Latest minor first (same major) + loopback `${url:...}` canary proof.
4. **Track D (`CVE-2022-1471`, `snakeyaml:1.33 -> 2.2`)** — Major jump → Coverage/Impact deep-dive + supplemented tests + surgical 4-line `LoaderOptions`/`TagInspector` patch.
5. **Track E (`CVE-2014-3577`, `commons-httpclient:3.1`)** — No upstream fix (EOL) → 5-option `REMEDIATION_PLAN_PROPOSAL.md`, paused at `PROPOSAL_READY` (`GR-008`).
