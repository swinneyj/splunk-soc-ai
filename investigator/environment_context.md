# SOC Environment Context & Splunk Schema Reference

## 1. Account & Host Naming Conventions
* **`*.am` accounts** (e.g., `TEST\admin.test`, `CORP2\admin.test`): Privileged administrator accounts.
* **`*.svc` accounts** (e.g., `scanner.test`, `service.test`, `tasks.test`): Automated service accounts.
* **Splunk Search Head (`splunk-sh-01`):** In `index=notable`, `host` is the search head (`splunk-sh-01`). The affected endpoint is stored in `src_host`, `orig_host`, or `dest`.

## 2. Authorized Infrastructure & Known Benign Baselines
* **Internal SMTP Relays (TCP/25):** `mail.example.invalid`, `mail-east.example.invalid`, `mail-west.example.invalid` (`198.51.100.24`, `198.51.100.25`). Common senders: SQL `DatabaseMail.exe`, `EnterpriseAppSvc` (`prqst.exe`, `tomcat9.exe`), and scheduled `ConvertDatabases.bat` -> PowerShell `Send-MailMessage`.
* **Relay SmartHost SMTP Relays (TCP/25):** `203.0.113.240/28` (`smarthost-01.mail.example.invalid`).
* **AWS GovCloud SSM & S3 (TCP/443):** `powershell.exe` spawned by `ssm-document-worker.exe` (`NT AUTHORITY\SYSTEM`) contacting `*.s3.cloud-region.example.invalid` or `ssm.cloud-region.example.invalid`, or scheduled S3 backup scripts (`backuptos3.ps1`, `sync-export.ps1`, `app-sync.ps1`, `sec-backup.ps1`).
* **ACAS / Nessus Authenticated Scans:** `scanner*.svc` via `wmiprvse.exe` -> `cmd.exe` (`\Windows\Temp\nessus_*.tmp`) or `powershell.exe` (`sajb {Get-Package -Name '*Acrobat*'}`) hitting `cdn.oneget.org`, `*.akamaitechnologies.com`, or `login.cloud.example.invalid` (TCP/443).
* **Microsoft Defender for Endpoint (MDE):** `powershell.exe` spawned by `SenseIR.exe` (`LOCAL SERVICE` / `SYSTEM`) running `\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\DataCollection\*.ps1`, or SmartScreen traffic to `*.defender-cloud.example.invalid` (TCP/443).
* **Windows OS & Compliance Tasks:** `rundll32.exe pcasvc.dll,pcapatchsdbtask` (`SYSTEM`, TCP/443); `runtimebroker.exe -embedding` (normal Windows Start Menu/Search interactive launch); `Evaluate-STIG.ps1 -Update` (`compliance-updates.example.invalid` / `198.51.100.72:443`); `training-sync.ps1` (`*.training.example.invalid` / `*.learning.example.invalid`).
* **Local Multicast / WS-Discovery:** `239.255.255.250` (`224.0.0.0/4`) and `ff02::c` (`ff00::/8`) on UDP/3702.

## 3. Splunk Index & Field Schema Cheat Sheet
* **`index=notable`:** Endpoint is in `src_host`, `orig_host`, or `dest` (never `host`). Destination is in `alert_destination`, `destinationips`, `dest_ip`, or `dest`. Rule name is in `search_name` / `rule_name`.
* **`index=Windows` — Sysmon (`source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`):**
  * `EventCode=1` (ProcessCreate): `host`, `User`, `ProcessGuid`, `ParentProcessGuid`, `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`.
  * `EventCode=3` (NetworkConnect): `Initiated`, `DestinationIp`, `DestinationHostname`, `DestinationPort`, `SourcePort`, `ProcessGuid`.
  * `EventCode=11` (FileCreate): `TargetFilename`, `Image`, `ProcessGuid`.
  * `EventCode=22` (DNSQuery): `QueryName`, `QueryResults`, `QueryStatus` (`0` = success), `ProcessGuid`.
* **`index=Windows` — PowerShell Operational (`source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"`):**
  * `EventCode IN (4103, 4104)`: `host`, `UserID`, `ScriptBlockText`, `Payload`, `Path` (use when Sysmon `EventCode=1` shows a bare interactive shell).
* **`index=Windows` — Windows System / Security:**
  * `EventCode IN (7045, 4697)` (Service Install): `ServiceName`, `ServiceFileName`, `ImagePath`, `ServiceType`, `StartType`, `AccountName`, `SubjectUserName`.
* **Approved Lookups:**
  * `dns_resolution_map_v2.csv` (rebuilt daily at 00:00 over 24h): Columns `lc_host`, `dest_ip`, `remoteURL`, `first_seen_epoch`, `last_seen_epoch`.
  * `high_risk_hosts.csv`: Join on `dnsName AS src_host` -> `vpr_score`, `risk_tier`, `vuln_count`.
