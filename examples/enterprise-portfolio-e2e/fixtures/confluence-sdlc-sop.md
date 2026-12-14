# HK Bank FOSS Vulnerability SDLC Standard (Confluence Export)

- All CRITICAL and HIGH remediation PRs must reference a Jira security ticket (`SEC-XXXX`) and attach `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`.
- Quick Wins (unused removals, minor/patch bumps, OpenVEX) may be fast-tracked for peer merge after automated tests pass.
- Major version upgrades (Track D) and No-Fix / EOL libraries (Track E) require Change Advisory Board (CAB) & AppSec sign-off prior to release.
- When Nexus Firewall quarantines an existing baseline library, Quick Wins must seal existing tests (`GR-002`) before unblocking, and Track D/E quarantines must be escalated as urgent build blockers.
