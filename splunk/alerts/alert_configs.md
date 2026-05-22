# Alert Configurations — Splunk SOC Lab

This document describes how to create and configure real-time alerts in Splunk for each detection use case.

---

## How to Create an Alert in Splunk

1. Run your SPL search in the **Search & Reporting** app
2. Click **Save As → Alert**
3. Configure:
   - **Title**: Descriptive name
   - **Alert Type**: Scheduled (cron) or Real-time
   - **Trigger Condition**: Number of results
   - **Actions**: Email / Webhook / Notable Event (ES)

---

## Alert Definitions

### ALERT-001 — SSH Brute Force
| Field | Value |
|-------|-------|
| **Name** | SOC - SSH Brute Force Detected |
| **Search** | `brute_force.spl` → Query #1 |
| **Schedule** | Every 5 minutes (`*/5 * * * *`) |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1110.001 |

---

### ALERT-002 — Brute Force Success (Critical)
| Field | Value |
|-------|-------|
| **Name** | SOC - Brute Force Resulted in Successful Logon |
| **Search** | `brute_force.spl` → Query #2 & #4 |
| **Schedule** | Every 5 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | Critical |
| **MITRE** | T1110, T1078 |

---

### ALERT-003 — LSASS Memory Access
| Field | Value |
|-------|-------|
| **Name** | SOC - LSASS Memory Access (Credential Dump Attempt) |
| **Search** | `privilege_escalation.spl` → Query #1 |
| **Schedule** | Real-time |
| **Trigger** | Number of results > 0 |
| **Severity** | Critical |
| **MITRE** | T1003.001 |

---

### ALERT-004 — Encoded PowerShell
| Field | Value |
|-------|-------|
| **Name** | SOC - Encoded or Obfuscated PowerShell |
| **Search** | `ioc_matching.spl` → Query #10 |
| **Schedule** | Every 5 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1059.001, T1027 |

---

### ALERT-005 — PsExec / WMI Lateral Movement
| Field | Value |
|-------|-------|
| **Name** | SOC - Remote Execution via PsExec or WMI |
| **Search** | `lateral_movement.spl` → Query #1 & #2 |
| **Schedule** | Every 10 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1021.002, T1047 |

---

### ALERT-006 — New Local Admin Account
| Field | Value |
|-------|-------|
| **Name** | SOC - New Local Administrator Account Created |
| **Search** | `privilege_escalation.spl` → Query #9 |
| **Schedule** | Every 15 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | Medium |
| **MITRE** | T1136.001 |

---

### ALERT-007 — IOC - Malicious IP Match
| Field | Value |
|-------|-------|
| **Name** | SOC - Known Malicious IP Detected in Traffic |
| **Search** | `ioc_matching.spl` → Query #5 |
| **Schedule** | Every 15 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1071 |

---

### ALERT-008 — Off-Hours Account Logon
| Field | Value |
|-------|-------|
| **Name** | SOC - User Logon Outside Business Hours |
| **Search** | `ioc_matching.spl` → Query #9 |
| **Schedule** | Every 30 minutes |
| **Trigger** | Number of results > 3 |
| **Severity** | Medium |
| **MITRE** | T1078 |

---

### ALERT-009 — Possible C2 Beaconing
| Field | Value |
|-------|-------|
| **Name** | SOC - Possible C2 Beaconing Detected |
| **Search** | `ioc_matching.spl` → Query #8 |
| **Schedule** | Every 1 hour |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1071.001, T1102 |

---

### ALERT-010 — Kerberos Password Spray
| Field | Value |
|-------|-------|
| **Name** | SOC - Kerberos Password Spray Detected |
| **Search** | `brute_force.spl` → Query #5 |
| **Schedule** | Every 10 minutes |
| **Trigger** | Number of results > 0 |
| **Severity** | High |
| **MITRE** | T1110.003 |

---

## Webhook / SIEM Integration (Optional)

For forwarding alerts to external tools (Slack, PagerDuty, JIRA):

```json
{
  "alert_name": "$name$",
  "severity": "$result.severity$",
  "search_name": "$name$",
  "results_link": "$results_link$",
  "trigger_time": "$trigger_time$",
  "result_count": "$job.resultCount$"
}
```

Configure under: **Alert Actions → Webhook → Webhook URL**
