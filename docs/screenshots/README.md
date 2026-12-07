# WARDEN UI Screenshots Index

All screenshots in this folder were captured directly from the live running WARDEN application (`http://localhost:3000/`) at `1440x900` resolution.

| Filename | Module / View | Highlights Shown |
|---|---|---|
| `01_dashboard_overview.png` | **SOC Dashboard** | 20 security events, 6 critical/high alerts, 1 active incident, 8 failed logins, 6 successful logins, 11 suspicious events, area chart & severity breakdown |
| `02_attack_simulation_lab.png` | **Attack Simulation Lab** | All 5 synthetic attack scenarios with MITRE ATT&CK IDs and `SYNTHETIC LAB MODE ONLY` indicator |
| `03_mitre_attack_coverage.png` | **MITRE ATT&CK Coverage** | `8/8 Techniques (100%)` coverage tracker, Enterprise tactic cards, and `T1110.001` details & recommendations |
| `04_soc_playbooks.png` | **SOC Investigation Playbooks** | 7 analyst-approved playbooks (`ANALYST-APPROVED ONLY`) and Brute-force Login Investigation checklist |
| `05_security_alerts_correlation.png` | **Security Alerts & Correlation** | Alerts table with `SIMULATED` badges, confidence scores (`99%`/`87%`/`74%`), correlation group (`CORR-89FC45BD`), and `Create Incident from Alert` |
| `06_reports_and_analytics.png` | **SOC Reports & Analytics** | Live MTTA (`4m`), False-Positive Rate (`0%`), Avg Detection Confidence (`87.1%`), rule effectiveness table, and CSV/PDF export actions |

## Copy-Paste Markdown Snippets

Assuming you place this folder at `docs/screenshots/` inside your GitHub repository:

```markdown
![SOC Dashboard Overview](docs/screenshots/01_dashboard_overview.png)
![Attack Simulation Lab](docs/screenshots/02_attack_simulation_lab.png)
![MITRE ATT&CK Coverage](docs/screenshots/03_mitre_attack_coverage.png)
![SOC Investigation Playbooks](docs/screenshots/04_soc_playbooks.png)
![Security Alerts and Correlation](docs/screenshots/05_security_alerts_correlation.png)
![SOC Reports and Threat Analytics](docs/screenshots/06_reports_and_analytics.png)
```
