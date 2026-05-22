# Lab Architecture — Splunk SOC Lab

## Virtual Machine Setup

### Recommended Specs

| VM | Role | OS | RAM | CPU | Disk |
|----|------|----|-----|-----|------|
| splunk-server | SIEM (Indexer + Search Head) | Ubuntu 22.04 | 8 GB | 4 vCPU | 80 GB |
| windows-victim | Target workstation | Windows 10 Pro | 4 GB | 2 vCPU | 60 GB |
| windows-dc | Active Directory DC | Windows Server 2019 | 4 GB | 2 vCPU | 60 GB |
| linux-target | Linux server target | Ubuntu 22.04 | 2 GB | 2 vCPU | 40 GB |
| attacker | Offensive tooling | Kali Linux | 4 GB | 2 vCPU | 60 GB |

**Total Estimated:** ~22 GB RAM, 14+ vCPU, 300 GB disk

> Minimum viable setup: splunk-server + windows-victim (12 GB RAM total)

---

## Network Configuration

### Recommended: Host-Only or Internal Network

```
Network: 192.168.100.0/24

splunk-server:   192.168.100.10
windows-victim:  192.168.100.20
windows-dc:      192.168.100.30
linux-target:    192.168.100.40
attacker:        192.168.100.50
```

**VirtualBox:** Set all adapters to "Host-Only Adapter" using the same vboxnet interface.  
**VMware:** Use "Host-Only" or "LAN Segment" for isolation.

> Add a second NAT adapter to the Splunk server only if you need internet access for app installs.

---

## Splunk Apps to Install

Install via **Splunk Web → Apps → Find More Apps** or Splunkbase:

| App | Purpose | URL |
|-----|---------|-----|
| Splunk Add-on for Microsoft Sysmon | Sysmon field extractions | [Splunkbase](https://splunkbase.splunk.com/app/5709) |
| Splunk Add-on for Windows | Windows Event Log parsing | [Splunkbase](https://splunkbase.splunk.com/app/742) |
| Splunk Security Essentials | Detection content library | [Splunkbase](https://splunkbase.splunk.com/app/3435) |
| Lookup File Editor | Manage IOC lookup tables | [Splunkbase](https://splunkbase.splunk.com/app/1724) |
| Timeline - Custom Visualization | Event timelines | [Splunkbase](https://splunkbase.splunk.com/app/3120) |

---

## Attack Simulation Tools

These tools are installed on the **Kali Linux (attacker)** VM only:

| Tool | Purpose | Install |
|------|---------|---------|
| Hydra | SSH/RDP brute force | `apt install hydra` |
| Metasploit | Exploitation framework | Pre-installed on Kali |
| Impacket | PsExec, Pass-the-Hash | `pip3 install impacket` |
| Mimikatz | Credential dumping | Windows binary |
| CrackMapExec | SMB lateral movement | `apt install crackmapexec` |
| BloodHound | AD enumeration | `apt install bloodhound` |
| Atomic Red Team | ATT&CK test cases | [GitHub](https://github.com/redcanaryco/atomic-red-team) |

---

## Quick Lab Health Check

Run these SPL queries after setup to verify data is flowing:

```spl
-- 1. Check all indexes are receiving data
| tstats count WHERE index=* BY index, sourcetype
| sort -count

-- 2. Verify Sysmon is ingesting
index=sysmon | head 5 | table _time, ComputerName, EventCode, Image

-- 3. Verify Windows Event Logs
index=wineventlog | head 5 | table _time, host, EventCode, Account_Name

-- 4. Verify Linux Auth
index=linux_auth | head 5 | table _time, host, _raw

-- 5. Check forwarder connections
| rest /services/deployment/server/clients
| table clientName, hostname, ip, phoneHomeTime
```
