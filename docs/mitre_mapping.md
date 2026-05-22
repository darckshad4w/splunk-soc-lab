# MITRE ATT&CK Technique Mapping — Splunk SOC Lab

This document maps each detection rule in this lab to the MITRE ATT&CK framework.

---

## Detection Coverage Matrix

| Alert / Search | ATT&CK Tactic | Technique ID | Technique Name | Data Source | Log Source |
|---------------|---------------|-------------|----------------|-------------|------------|
| SSH Brute Force | Credential Access | T1110.001 | Password Guessing | Authentication Logs | `linux_auth` |
| RDP Brute Force | Credential Access | T1110.001 | Password Guessing | Windows Event Logs | `wineventlog` EID 4625 |
| Kerberos Spray | Credential Access | T1110.003 | Password Spraying | Windows Event Logs | `wineventlog` EID 4771 |
| LSASS Access | Credential Access | T1003.001 | LSASS Memory | Sysmon | EID 10 |
| Mimikatz CLI | Credential Access | T1003.001 | LSASS Memory | Sysmon | EID 1 |
| Token Impersonation | Privilege Escalation | T1134.001 | Token Impersonation | Windows Event Logs | EID 4672 |
| UAC Bypass | Privilege Escalation | T1548.002 | Bypass UAC | Sysmon | EID 1 |
| Scheduled Task PrivEsc | Privilege Escalation | T1053.005 | Scheduled Task | Windows Event Logs | EID 4698 |
| New Admin Account | Persistence | T1136.001 | Local Account | Windows Event Logs | EID 4720, 4732 |
| Registry Run Key | Persistence | T1547.001 | Registry Run Keys | Sysmon | EID 13 |
| New Service | Persistence | T1543.003 | Windows Service | Windows Event Logs | EID 7045 |
| WMI Subscription | Persistence | T1546.003 | WMI Event Subscription | Sysmon | EID 19/20/21 |
| PsExec Execution | Lateral Movement | T1021.002 | SMB/Windows Admin Shares | Sysmon | EID 1 |
| WMI Remote Exec | Lateral Movement | T1047 | WMI | Sysmon | EID 1, 20, 21 |
| Pass-the-Hash | Lateral Movement | T1550.002 | Pass the Hash | Windows Event Logs | EID 4624 |
| Pass-the-Ticket | Lateral Movement | T1550.003 | Pass the Ticket | Windows Event Logs | EID 4769 |
| Admin Share Access | Lateral Movement | T1021.002 | SMB Shares | Windows Event Logs | EID 5140 |
| Encoded PowerShell | Defense Evasion | T1027, T1059.001 | Obfuscated Files | Sysmon | EID 1 |
| Malicious IP IOC | Command & Control | T1071 | App Layer Protocol | Network/Sysmon | Multiple |
| DNS to C2 Domains | Command & Control | T1071.004 | DNS | Sysmon | EID 22 |
| C2 Beaconing | Command & Control | T1071.001 | Web Protocols | Sysmon | EID 3 |
| Malicious Hash IOC | Execution | T1204 | User Execution | Sysmon | EID 1, 11 |
| Off-Hours Logon | Initial Access | T1078 | Valid Accounts | Windows Event Logs | EID 4624 |
| Sudo Escalation | Privilege Escalation | T1548.003 | Sudo and Sudo Caching | Linux Auth | `linux_secure` |

---

## Tactic Coverage Summary

| Tactic | # Detections |
|--------|-------------|
| Credential Access | 4 |
| Privilege Escalation | 4 |
| Persistence | 4 |
| Lateral Movement | 5 |
| Defense Evasion | 1 |
| Command & Control | 3 |
| Execution | 1 |
| Initial Access | 1 |
| **Total** | **23** |

---

## ATT&CK Navigator Layer

To visualise coverage in ATT&CK Navigator:
1. Visit [https://mitre-attack.github.io/attack-navigator/](https://mitre-attack.github.io/attack-navigator/)
2. Click **Open Existing Layer → Upload from local**
3. Upload the JSON file at `docs/attack_navigator_layer.json`

---

## Recommended Reading

- [MITRE ATT&CK Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/)
- [Splunk MITRE ATT&CK App](https://splunkbase.splunk.com/app/4617)
- [SIGMA Rules (community detection rules)](https://github.com/SigmaHQ/sigma)
- [Atomic Red Team (attack simulations)](https://github.com/redcanaryco/atomic-red-team)
