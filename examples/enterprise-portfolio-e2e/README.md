# Enterprise Multi-Application Polyglot E2E Case

This end-to-end portfolio fixture demonstrates **6 banking applications** across **3 ecosystems** (**2 Java Spring Boot**, **2 React.js**, **2 Python Flask**) with **24 CVE findings** (**6 Shared Cross-App CVEs** + **12 Unique App-Specific CVEs**), plus **Sonatype IQ enrichment**, **`Agent.md` + Confluence SDLC alignment**, **partial failure retry + standalone aggregation**, and **internal Nexus Firewall baseline quarantine recovery**.

## Application & CVE Matrix

| Application | Ecosystem | Shared Cross-App CVEs | Unique App-Specific CVEs | Special Scenarios |
| :--- | :--- | :--- | :--- | :--- |
| `hk-remittance-service` | Java Spring Boot | `CVE-2022-42889`, `CVE-2022-1471` | `CVE-2015-7501`, `CVE-2021-29425`, `CVE-2014-3577` | Full 5-track Java showcase + Sonatype IQ column |
| `hk-fx-settlement-service` | Java Spring Boot | `CVE-2022-42889`, `CVE-2022-1471` | `CVE-2020-36518` (`jackson-databind`) | `Agent.md` + Confluence SDLC + Sonatype IQ + **Nexus Quarantine** on `commons-text:1.9` |
| `hk-remittance-portal` | React.js / Vite | `CVE-2021-23337` (Track A VEX), `CVE-2022-21680` | `CVE-2022-24999`, `CVE-2023-45857`, `CVE-2020-7661` | Full 5-track React showcase |
| `hk-wealth-dashboard` | React.js / Vite | `CVE-2021-23337` (Track C minor — calls `_.template`), `CVE-2022-21680` | `CVE-2021-44906` (`minimist` Track B unused) | Same shared CVE (`lodash`) routes differently by actual call-graph reachability |
| `hk-remittance-flask-api` | Python Flask | `CVE-2024-34064` (Track A VEX), `CVE-2024-23342` | `CVE-2022-29217`, `CVE-2023-32681`, `CVE-2022-34749` | Full 5-track Python showcase |
| `hk-kyc-screening-api` | Python Flask | `CVE-2024-34064` (Track C minor — uses `\|xmlattr`), `CVE-2024-23342` | `CVE-2023-30861` (`Flask` minor) | Same shared CVE (`Jinja2`) routes differently by actual template reachability |

## Running Via Agent Skill CLI

```bash
# 1. Parallel divide-and-conquer run across all 6 apps (can pass --no-aggregate to aggregate separately)
node packages/foss-remediator-skill/scripts/cli.mjs portfolio-run \
  --csv examples/enterprise-portfolio-e2e/enterprise-intake.csv \
  --repo-map <repo-map.json> \
  --iq-map <iq-map.json> \
  --confluence-map <confluence-map.json> \
  --out-dir .foss-remediator/enterprise-demo \
  --concurrency 4

# 2. If any application failed mid-run, retry ONLY the failed application(s)
node packages/foss-remediator-skill/scripts/cli.mjs portfolio-retry \
  --csv examples/enterprise-portfolio-e2e/enterprise-intake.csv \
  --repo-map <repo-map.json> \
  --out-dir .foss-remediator/enterprise-demo \
  --concurrency 4

# 3. Run executive aggregation completely separately at any later time
node packages/foss-remediator-skill/scripts/cli.mjs portfolio-aggregate \
  --out-dir .foss-remediator/enterprise-demo
```
