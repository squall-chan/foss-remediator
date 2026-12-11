---
description: Run Phase 1 source mapping, reachability triage, SemVer/EOL track routing, and OpenVEX emission on a target repo.
agent: foss-triage
---

Perform Phase 1 triage on `$ARGUMENTS`:
1. Build compact structural source map via `foss-repo-map` (`action: "build"`).
2. Run `foss-sca` (`action: "triage-repo"`) enforcing SemVer minor-first and >= 3-month EOL horizon.
3. For Track A unreachable CVEs, emit OpenVEX v0.2.0 via `foss-vex`.
4. For Track D major upgrades and Track E no-fix CVEs, run `foss-impact` to produce coverage/impact or 5-option remediation proposals.
Return a concise prioritized triage table.
