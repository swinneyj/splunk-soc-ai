# Autonomous Splunk Cloud ES Investigator — Evaluation Log

Track real notable test runs here to measure accuracy, turn efficiency, and regressions as the universal bootstrapper and prompt evolve.

| Date | Rule Name | Host / Entity | Mode | Turns Used | Verdict | Confidence | Outcome / Notes |
|:---|:---|:---|:---|:---|:---|:---|:---|
| 2026-12-08 | Endpoint - Suspicious LotL Process Outbound Connection - Rule | WKS-TEST-0120 (`198.51.100.24`) | Playbook (v1) | 5/5 (Budget Exhausted) | Undetermined | 0.80 | Narrow `-70m` window missed daily 02:00 AM batch event from prior day (`12/04 14:11`). |
| 2026-12-08 | Endpoint - Suspicious LotL Process Outbound Connection - Rule | WKS-TEST-0120 (`198.51.100.24`) | Playbook (v2, `-24h` + schedule context) | 0/5 (Early Stop) | Benign Positive | 0.96 | Full `ProcessGuid`-linked `1 -> 22 -> 3` lineage (`ConvertDatabases.bat` -> `Send-MailMessage` -> `mail.example.invalid:25`). Production-grade. |
| TBD | Endpoint - Windows Service Created in Suspicious Path - Rule | wkstn-0120.example.invalid | Zero-Config Bootstrap | - | - | - | Cold-start benchmark #1 (no per-rule `playbook.json`). |
| TBD | Threat - F5 APM Individual Certificate or Policy Rejection Burst - Rule | `203.0.113.99` | Zero-Config Bootstrap | - | - | - | Cold-start benchmark #2 (add F5 index to `policy.json` first). |
