# 🛡️ Splunk SOC Lab — SIEM & Detection Engineering Home Lab

A fully functional Security Operations Center (SOC) lab built on Splunk, designed to simulate real-world threat detection, incident investigation, and detection engineering workflows.

---

## 📌 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Log Sources Ingested](#log-sources-ingested)
- [Detection Use Cases](#detection-use-cases)
- [Lab Setup](#lab-setup)
- [Splunk Configuration](#splunk-configuration)
- [Dashboards](#dashboards)
- [Correlation Searches & Alerts](#correlation-searches--alerts)
- [SOC Workflows Practised](#soc-workflows-practised)
- [Screenshots](#screenshots)
- [References](#references)

---

## Overview

This lab simulates a production-grade SOC environment using Splunk as the SIEM. It ingests logs from Windows (Sysmon + Event Logs), Linux (auth logs), and IDS/IPS alerts to detect adversarial techniques mapped to the **MITRE ATT&CK** framework.

**Key Goals:**
- Build and tune detection rules from scratch
- Practice alert triage and incident investigation
- Develop familiarity with SPL (Splunk Processing Language)
- Understand attacker TTPs through hands-on simulation

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     SOC Lab Network                          │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │  Windows 10  │    │  Windows     │    │  Linux       │  │
│  │  (Victim)    │    │  Server 2019 │    │  (Ubuntu)    │  │
│  │  Sysmon +    │    │  (AD/DC)     │    │  Auth Logs   │  │
│  │  WinEvtLog   │    │  WinEvtLog   │    │  Syslog      │  │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘  │
│         │                   │                   │           │
│         └───────────────────┴───────────────────┘           │
│                             │                               │
│                    ┌────────▼────────┐                      │
│                    │  Splunk         │                      │
│                    │  Universal      │                      │
│                    │  Forwarder      │                      │
│                    └────────┬────────┘                      │
│                             │                               │
│                    ┌────────▼────────┐                      │
│                    │  Splunk         │                      │
│                    │  Enterprise     │                      │
│                    │  (Indexer +     │                      │
│                    │   Search Head)  │                      │
│                    └─────────────────┘                      │
│                                                             │
│  ┌──────────────┐                                           │
│  │  Snort IDS   │──────────────────────────────────────────▶│
│  │  (IDS/IPS)   │         Alert Logs                        │
│  └──────────────┘                                           │
└─────────────────────────────────────────────────────────────┘
```

**Platform:** VirtualBox / VMware Workstation  
**SIEM:** Splunk Enterprise (Free Trial / Developer License)  
**OS Versions:** Windows 10, Windows Server 2019, Ubuntu 22.04 LTS

---

## Log Sources Ingested

| Source | Index | Sourcetype | Description |
|--------|-------|------------|-------------|
| Sysmon | `sysmon` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Process creation, network connections, file events |
| Windows Event Logs | `wineventlog` | `WinEventLog:Security` | Logon events, account changes, privilege use |
| Windows Event Logs | `wineventlog` | `WinEventLog:System` | Service installs, system changes |
| Linux Auth | `linux_auth` | `linux_secure` | SSH logins, sudo usage, PAM events |
| Snort IDS | `ids_alerts` | `snort` | Network-based IOC matches, signature alerts |

---

## Detection Use Cases

### 🔴 Brute Force Detection
- **Technique:** T1110 — Brute Force
- SSH brute force against Linux hosts
- Windows RDP/SMB brute force
- Kerberos password spray attacks

### 🟠 Privilege Escalation
- **Technique:** T1078 — Valid Accounts / T1134 — Access Token Manipulation
- Local privilege escalation via scheduled tasks
- Token impersonation detection
- Suspicious LSASS access

### 🟡 Lateral Movement
- **Technique:** T1021 — Remote Services
- Pass-the-Hash / Pass-the-Ticket
- WMI and PsExec remote execution
- SMB lateral movement patterns

### 🟣 Persistence
- **Technique:** T1547 — Boot or Logon Autostart
- Registry run key modifications
- Scheduled task creation
- New service installation

### 🔵 IOC Matching
- Known malicious IPs, domains, and file hashes
- Real-time alerting on IOC hits

---

## Lab Setup

### Prerequisites

- VirtualBox or VMware Workstation
- Splunk Enterprise (Free 60-day trial or [Splunk Developer license](https://dev.splunk.com/enterprise/dev_license/))
- Sysmon ([download](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon))
- Splunk Universal Forwarder ([download](https://www.splunk.com/en_us/download/universal-forwarder.html))

---

### Step 1 — Install Splunk Enterprise

```bash
# On the Splunk server (Ubuntu or Windows)

# Ubuntu:
wget -O splunk-9.x.x-linux-2.6-amd64.deb \
  'https://download.splunk.com/products/splunk/releases/9.x.x/linux/splunk-9.x.x-linux-2.6-amd64.deb'

sudo dpkg -i splunk-9.x.x-linux-2.6-amd64.deb

sudo /opt/splunk/bin/splunk start --accept-license

# Enable Splunk at boot
sudo /opt/splunk/bin/splunk enable boot-start

# Access Web UI
# http://<splunk-server-ip>:8000
```

```powershell
# Windows: Run the installer MSI and follow the wizard
# Default path: C:\Program Files\Splunk\
# Start the service:
Start-Service SplunkD
```

---

### Step 2 — Configure Splunk to Receive Data (Listening Port)

In Splunk Web UI:
1. Go to **Settings → Forwarding and Receiving**
2. Under **Receive data**, click **Add new**
3. Set port to `9997`

Or via CLI:
```bash
/opt/splunk/bin/splunk enable listen 9997 -auth admin:yourpassword
```

---

### Step 3 — Create Indexes

```bash
# Create indexes via Splunk CLI
/opt/splunk/bin/splunk add index sysmon
/opt/splunk/bin/splunk add index wineventlog
/opt/splunk/bin/splunk add index linux_auth
/opt/splunk/bin/splunk add index ids_alerts
```

Or in Web UI: **Settings → Indexes → New Index**

---

### Step 4 — Install & Configure Sysmon (Windows Hosts)

```powershell
# Download SwiftOnSecurity Sysmon config (highly recommended baseline)
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" `
  -OutFile "C:\sysmonconfig.xml"

# Install Sysmon with config
.\Sysmon64.exe -accepteula -i C:\sysmonconfig.xml

# Verify Sysmon service is running
Get-Service Sysmon64

# Update Sysmon config
.\Sysmon64.exe -c C:\sysmonconfig.xml
```

---

### Step 5 — Install Splunk Universal Forwarder (Windows)

```powershell
# Install UF silently
msiexec.exe /i splunkforwarder-9.x.x-x64-release.msi `
  RECEIVING_INDEXER="<splunk-server-ip>:9997" `
  WINEVENTLOG_SEC_ENABLE=1 `
  WINEVENTLOG_SYS_ENABLE=1 `
  WINEVENTLOG_APP_ENABLE=1 `
  AGREETOLICENSE=Yes /quiet

# Or manually configure after install
cd "C:\Program Files\SplunkUniversalForwarder\bin"

# Add forward server
.\splunk.exe add forward-server <splunk-server-ip>:9997 -auth admin:yourpassword

# Add Windows Event Log monitors
.\splunk.exe add monitor "WinEventLog://Security"
.\splunk.exe add monitor "WinEventLog://System"
.\splunk.exe add monitor "WinEventLog://Microsoft-Windows-Sysmon/Operational"

# Restart forwarder
.\splunk.exe restart
```

---

### Step 6 — Install Splunk Universal Forwarder (Linux)

```bash
# Download and install
wget -O splunkforwarder-9.x.x-linux-2.6-amd64.deb \
  'https://download.splunk.com/products/universalforwarder/releases/9.x.x/linux/splunkforwarder-9.x.x-linux-2.6-amd64.deb'

sudo dpkg -i splunkforwarder-9.x.x-linux-2.6-amd64.deb

# Start and accept license
sudo /opt/splunkforwarder/bin/splunk start --accept-license

# Add forwarding server
sudo /opt/splunkforwarder/bin/splunk add forward-server <splunk-server-ip>:9997

# Add log monitors
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/auth.log -index linux_auth -sourcetype linux_secure
sudo /opt/splunkforwarder/bin/splunk add monitor /var/log/syslog -index linux_auth -sourcetype syslog

# Restart
sudo /opt/splunkforwarder/bin/splunk restart
```

---

## Splunk Configuration

### `inputs.conf` — Windows Forwarder

See [`splunk/inputs/inputs_windows.conf`](splunk/inputs/inputs_windows.conf)

### `inputs.conf` — Linux Forwarder

See [`splunk/inputs/inputs_linux.conf`](splunk/inputs/inputs_linux.conf)

### `outputs.conf` — Universal Forwarder

See [`splunk/inputs/outputs.conf`](splunk/inputs/outputs.conf)

---

## Dashboards

| Dashboard | File | Description |
|-----------|------|-------------|
| SOC Overview | [`splunk/dashboards/soc_overview.xml`](splunk/dashboards/soc_overview.xml) | High-level alert counts, top source IPs, recent events |
| Brute Force Monitor | [`splunk/dashboards/brute_force.xml`](splunk/dashboards/brute_force.xml) | SSH/RDP/SMB failed login tracking |
| Lateral Movement | [`splunk/dashboards/lateral_movement.xml`](splunk/dashboards/lateral_movement.xml) | WMI, PsExec, SMB admin share activity |
| Privilege Escalation | [`splunk/dashboards/privesc.xml`](splunk/dashboards/privesc.xml) | LSASS access, token manipulation, UAC bypass |

### Importing Dashboards

1. In Splunk Web UI, go to **Search & Reporting**
2. Click **Dashboards → Create New Dashboard**
3. Select **Source** view and paste the XML content

---

## Correlation Searches & Alerts

See full SPL queries in [`splunk/searches/`](splunk/searches/)

### Brute Force — SSH (Linux)

```spl
index=linux_auth sourcetype=linux_secure "Failed password"
| rex field=_raw "from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failures by src_ip, _time span=5m
| where failures > 5
| table _time, src_ip, failures
| sort -failures
```

### Brute Force — Windows RDP/SMB (Event ID 4625)

```spl
index=wineventlog EventCode=4625
| stats count as failures by src_ip, user, host
| where failures > 10
| eval alert="Possible Brute Force"
| table _time, src_ip, user, host, failures, alert
```

### Successful Login After Brute Force

```spl
index=wineventlog (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as failures,
        count(eval(EventCode=4624)) as success by src_ip, user
| where failures > 5 AND success > 0
| eval alert="Brute Force Succeeded"
| table src_ip, user, failures, success, alert
```

### Privilege Escalation — LSASS Access (Sysmon Event ID 10)

```spl
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| where NOT (SourceImage="*MsMpEng.exe" OR SourceImage="*svchost.exe")
| table _time, ComputerName, SourceImage, TargetImage, GrantedAccess
| sort -_time
```

### Lateral Movement — PsExec/WMI Detection

```spl
index=sysmon EventCode=1
  (CommandLine="*psexec*" OR ParentImage="*wmiprvse.exe" OR CommandLine="*wmic*")
| table _time, ComputerName, User, CommandLine, ParentImage
| sort -_time
```

### Suspicious Scheduled Task Creation (Event ID 4698)

```spl
index=wineventlog EventCode=4698
| rex field=_raw "Task Name:\s+(?P<task_name>[^\r\n]+)"
| rex field=_raw "Task Content:\s+(?P<task_content>.+)"
| table _time, host, user, task_name, task_content
| sort -_time
```

### New Service Installation (Event ID 7045)

```spl
index=wineventlog EventCode=7045
| table _time, host, ServiceName, ServiceFileName, ServiceType, ServiceStartType
| sort -_time
```

### Registry Run Key Modification (Sysmon Event ID 13)

```spl
index=sysmon EventCode=13
  TargetObject IN ("*\\Run\\*", "*\\RunOnce\\*", "*\\RunServices\\*")
| table _time, ComputerName, User, TargetObject, Details
| sort -_time
```

### IOC Matching — Known Malicious IPs

```spl
index=* src_ip IN (
  "185.220.101.0/24",
  "45.33.32.0/24"
)
| stats count by src_ip, dest_ip, index, sourcetype
| eval alert="IOC Hit - Known Malicious IP"
| table _time, src_ip, dest_ip, alert, count
```

### Anomalous Account Activity — Off-Hours Logon

```spl
index=wineventlog EventCode=4624 Logon_Type=2
| eval hour=strftime(_time, "%H")
| where hour < 6 OR hour > 22
| table _time, user, src_ip, host, Logon_Type
| sort -_time
```

---

## SOC Workflows Practised

### Alert Triage Process

```
1. RECEIVE ALERT
   └── Check alert name, severity, and source system

2. INITIAL INVESTIGATION
   ├── Identify affected host(s) and user(s)
   ├── Pull surrounding event logs (±30 min window)
   └── Determine if alert is True Positive / False Positive

3. PIVOT & ENRICH
   ├── Correlate with other log sources
   ├── Check source IP reputation (VirusTotal, AbuseIPDB)
   └── Identify related IOCs (hashes, domains, IPs)

4. ESCALATION / CONTAINMENT
   ├── If confirmed threat: escalate to Tier 2 / Incident Response
   ├── Document findings in ticket
   └── Initiate containment (isolate host, disable account)

5. DOCUMENTATION
   └── Complete incident report with timeline and IOCs
```

### Investigation Queries — General Purpose

```spl
-- All activity from a specific host in last 24h
index=* host="<hostname>" earliest=-24h
| stats count by sourcetype, EventCode
| sort -count

-- User activity timeline
index=* user="<username>" earliest=-7d
| table _time, index, sourcetype, EventCode, host, src_ip
| sort _time

-- Network connections from a process (Sysmon)
index=sysmon EventCode=3 Image="*<process_name>*"
| table _time, ComputerName, Image, DestinationIp, DestinationPort
| sort -_time
```

---

## Project Structure

```
splunk-soc-lab/
├── README.md
├── splunk/
│   ├── inputs/
│   │   ├── inputs_windows.conf
│   │   ├── inputs_linux.conf
│   │   └── outputs.conf
│   ├── searches/
│   │   ├── brute_force.spl
│   │   ├── lateral_movement.spl
│   │   ├── privilege_escalation.spl
│   │   ├── persistence.spl
│   │   └── ioc_matching.spl
│   ├── dashboards/
│   │   ├── soc_overview.xml
│   │   ├── brute_force.xml
│   │   ├── lateral_movement.xml
│   │   └── privesc.xml
│   └── alerts/
│       └── alert_configs.md
├── scripts/
│   ├── setup/
│   │   ├── install_splunk.sh
│   │   └── install_sysmon.ps1
│   ├── windows/
│   │   └── configure_forwarder.ps1
│   └── linux/
│       └── configure_forwarder.sh
├── docs/
│   ├── architecture.md
│   ├── mitre_mapping.md
│   └── investigation_playbooks.md
└── logs/
    └── samples/
        ├── sample_sysmon.xml
        ├── sample_wineventlog.txt
        └── sample_auth.log
```

---

## References

- [Splunk Documentation](https://docs.splunk.com/Documentation/Splunk)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Splunk Security Essentials App](https://splunkbase.splunk.com/app/3435)
- [Boss of the SOC (BOTS) Dataset](https://github.com/splunk/botsv3)
- [Olaf Hartong's Sysmon Modular](https://github.com/olafhartong/sysmon-modular)
- [DetectionLab](https://github.com/clong/DetectionLab)

---

## ⚠️ Disclaimer

This lab is built for **educational purposes only**. All attack simulations are performed in an **isolated, controlled environment**. Do not use any techniques or tools from this lab on systems you do not own or have explicit written permission to test.
