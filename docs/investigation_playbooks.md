# SOC Investigation Playbooks — Splunk SOC Lab

Step-by-step investigation workflows for each alert type. These mirror real Tier 1/2 SOC analyst processes.

---

## Playbook Index

1. [Brute Force Alert Investigation](#1-brute-force-alert-investigation)
2. [Privilege Escalation Investigation](#2-privilege-escalation-investigation)
3. [Lateral Movement Investigation](#3-lateral-movement-investigation)
4. [Malware / IOC Hit Investigation](#4-malware--ioc-hit-investigation)
5. [Anomalous Account Activity](#5-anomalous-account-activity)

---

## 1. Brute Force Alert Investigation

**Trigger:** ALERT-001 / ALERT-002 / ALERT-003

### Step 1 — Confirm the Alert
```spl
-- Find all failures from the flagged IP in last 1 hour
index=linux_auth OR index=wineventlog
  (sourcetype=linux_secure "Failed password" OR EventCode=4625)
| rex field=_raw "from (?P<src_ip_linux>\d+\.\d+\.\d+\.\d+)"
| eval src_ip=coalesce('IpAddress', src_ip_linux)
| where src_ip="<FLAGGED_IP>"
| table _time, src_ip, user, host, sourcetype
| sort _time
```

### Step 2 — Check if Any Login Succeeded
```spl
index=wineventlog EventCode=4624 OR index=linux_auth "Accepted"
| rex field=_raw "from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
| eval src_ip=coalesce('IpAddress', src_ip)
| where src_ip="<FLAGGED_IP>"
| table _time, src_ip, user, host
```

### Step 3 — Check IP Reputation
- Query [AbuseIPDB](https://www.abuseipdb.com/)
- Query [VirusTotal](https://www.virustotal.com/)
- Check internal asset inventory for internal IPs

### Step 4 — Investigate Target Account(s)
```spl
-- What has this account done recently?
index=* user="<TARGET_USER>" earliest=-24h
| table _time, index, sourcetype, EventCode, host, src_ip
| sort _time
```

### Step 5 — Decision
| Finding | Action |
|---------|--------|
| External IP, many failures, no success | True Positive — Block IP, document |
| External IP, failures + success | **Critical** — Escalate, isolate host, reset password |
| Internal IP, scanner/backup service | False Positive — Tune whitelist |

---

## 2. Privilege Escalation Investigation

**Trigger:** ALERT (LSASS Access / Token Impersonation / UAC Bypass)

### Step 1 — Identify Affected Host and Process
```spl
-- All Sysmon events from that host in last 30 min
index=sysmon ComputerName="<HOSTNAME>" earliest=-30m
| table _time, EventCode, Image, CommandLine, User, TargetImage
| sort _time
```

### Step 2 — Build Process Timeline
```spl
-- Process creation chain
index=sysmon EventCode=1 ComputerName="<HOSTNAME>"
| table _time, ProcessId, ParentProcessId, User, Image, CommandLine, ParentImage
| sort _time
```

### Step 3 — Check for LSASS Dump Output File
```spl
index=sysmon EventCode=11 ComputerName="<HOSTNAME>"
  TargetFilename IN ("*\\lsass*", "*\\debug*", "*.dmp", "*procdump*")
| table _time, Image, TargetFilename, User
```

### Step 4 — Check for Lateral Movement Followup
```spl
-- Was a new logon from this host soon after?
index=wineventlog EventCode=4624 earliest=-1h
| where host="<HOSTNAME>" OR src_ip="<HOST_IP>"
| table _time, Account_Name, src_ip, host, Logon_Type
```

### Step 5 — Escalation Criteria
Escalate to Tier 2 / IR if:
- LSASS dump file found on disk
- Process spawned by unexpected parent
- Lateral movement detected after escalation event
- New admin account created post-escalation

---

## 3. Lateral Movement Investigation

**Trigger:** PsExec / WMI / SMB / Pass-the-Hash alerts

### Step 1 — Identify Source and Destination
```spl
-- All network connections from source host (Sysmon)
index=sysmon EventCode=3 ComputerName="<SOURCE_HOST>" earliest=-1h
| stats count by DestinationIp, DestinationPort, Image
| sort -count
```

### Step 2 — Check What Was Executed Remotely
```spl
-- Process creation on destination host around same time
index=sysmon EventCode=1 ComputerName="<DEST_HOST>" earliest=-1h
| where User NOT IN ("SYSTEM", "NT AUTHORITY\\SYSTEM")
| table _time, User, Image, CommandLine, ParentImage
| sort _time
```

### Step 3 — Check Authentication Events
```spl
-- Type 3 network logons from source
index=wineventlog EventCode=4624 Logon_Type=3
  src_ip="<SOURCE_IP>"
| table _time, Account_Name, host, src_ip, Authentication_Package
```

### Step 4 — Scope Assessment
```spl
-- How many hosts has this account touched?
index=wineventlog EventCode=4624 Account_Name="<ACCOUNT>"
| stats dc(host) as unique_hosts, values(host) as hosts by Account_Name
```

---

## 4. Malware / IOC Hit Investigation

**Trigger:** IOC match on IP, domain, or file hash

### Step 1 — Identify the Source Process
```spl
-- Which process made the connection to the malicious IP?
index=sysmon EventCode=3 DestinationIp="<MALICIOUS_IP>"
| table _time, ComputerName, User, Image, SourcePort, DestinationPort
| sort _time
```

### Step 2 — File Hash Check
```spl
-- Get hash of the process image
index=sysmon EventCode=1 Image="<PROCESS_PATH>" ComputerName="<HOST>"
| table _time, Image, Hashes, CommandLine, ParentImage
```

### Step 3 — Check Persistence
```spl
-- Did it install persistence?
index=sysmon (EventCode=13 OR EventCode=20 OR EventCode=21) ComputerName="<HOST>"
| table _time, EventCode, TargetObject, Details, Image
```

### Step 4 — Check for Lateral Spread
```spl
-- Did the process connect to other internal hosts?
index=sysmon EventCode=3 Image="<PROCESS_IMAGE>" ComputerName="<HOST>"
| stats dc(DestinationIp) as unique_dests, values(DestinationIp) as dests
```

---

## 5. Anomalous Account Activity

**Trigger:** Off-hours logon / multiple host access

### Step 1 — Baseline the Account
```spl
-- Normal working hours for this account (last 30 days)
index=wineventlog EventCode=4624 Account_Name="<USER>"
  earliest=-30d latest=-1d
| eval hour=tonumber(strftime(_time, "%H"))
| stats count by hour
| sort hour
```

### Step 2 — Compare to Anomalous Event
```spl
-- What did the account do after the off-hours logon?
index=* user="<USER>" OR Account_Name="<USER>"
  earliest="<ALERT_TIME>" latest="+2h"
| table _time, index, sourcetype, EventCode, host, CommandLine
| sort _time
```

### Step 3 — Check for MFA Bypass or Account Takeover IOCs
- Review VPN/remote access logs for this account
- Check geolocation of source IP vs normal location
- Verify with user via out-of-band channel (phone/manager)

---

## General Investigation Tips

```spl
-- 1. Expand context around an alert (±30 min around event)
index=* host="<HOST>" earliest="-30m@m" latest="+30m@m"
| table _time, sourcetype, EventCode, user, src_ip, CommandLine
| sort _time

-- 2. Correlate across all log sources for a user
index=* (user="<USER>" OR Account_Name="<USER>" OR TargetUserName="<USER>")
  earliest=-24h
| stats count by index, sourcetype, EventCode
| sort -count

-- 3. Find the parent/child process chain
index=sysmon EventCode=1 ComputerName="<HOST>"
| table _time, ProcessId, ParentProcessId, Image, ParentImage, CommandLine
| sort _time

-- 4. Quickly check if a host is still active
index=* host="<HOST>" earliest=-5m
| stats count by sourcetype
```
