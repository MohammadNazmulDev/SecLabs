# 01: Detecting encoded PowerShell with Sysmon

**Goal:** Run a harmless encoded PowerShell command, find it in the System logs, and write a Sigma rule to catch it.

> **Sigma rule:** A small text file (YAML) that describes what suspicious activity looks like in logs. You write it once, then convert it into a search for Splunk, Elastic, Sentinel and others. Think of it as YARA, but for logs instead of files.

> **MITRE ATT&CK:** A free public catalog of how real attackers operate, built from real-world incidents. It gives everyone in security the same names and IDs for the same behavior.

**MITRE ATT&CK techniques:**
- T1059.001 - PowerShell
- T1027.010 - Command Obfuscation

## Setup

| Item | Details |
|------|---------|
| Host | Any new Windows version |
| Sysmon | Any new version from Microsoft |
| Config | SwiftOnSecurity sysmon-config |
| Logs viewed in | Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational |

## Steps

### 1. Download Sysmon

Download it from https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon. It's a zip file, so unzip it.

### 2. Download the config

After that is done, go to this link and download this XML (eXtensible Markup Language) file:
https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml

### 3. Install Sysmon

In the Sysmon folder, right-click, open Terminal and type:

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

### 4. What just happened

If you read the output, it copied itself to the C folder:

```
INFO copied binary to C:\WINDOWS\sysmon64.exe
```

- This means even if I delete the desktop Sysmon folder, it will auto start every time I start my Windows.
- It also created its own event log channel, which is where its events show up in Event Viewer.
- It also loaded a kernel driver called `SysmonDrv`. This sits in the kernel and sees every process start, file write and connection, then hands them to the service to log.
- The altitude `385201` is its spot in the filesystem filter stack, the same way EDR tools hook in.

Basically, we have a tiny little SOC now.
