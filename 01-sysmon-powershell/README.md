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

In the Sysmon folder, right-click, open Terminal (as Administrator) and type:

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

## What I ran

We are going to do a simple test for our Sysmon here, which will be a little encoded command. Attackers use `-EncodedCommand` to hide what they run, and PowerShell expects it as Base64 of UTF-16LE text, and that's what `Unicode` means.

### 5. Encode the command

So now in any PowerShell window just type this, no admin needed:

```powershell
$cmd = 'Write-Output "Hello from SecLabs"'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
$enc
```

It will return a Base64 string.

### 6. Run the encoded command

So after that we can easily call on the command now via this command:

```powershell
PS C:\Users\user\Desktop\Sysmon> powershell.exe -NoProfile -EncodedCommand $enc
Hello From SecLabs
```

> `-NoProfile` just means it will open PowerShell with none of your personal settings in it.

Now we will go in and view the event and see if we caught it or not!

## What I found

### 7. Open the Sysmon log

Press **Win+R**, type `eventvwr.msc`, press **Enter**, then in the left pane open **Applications and Services Logs > Microsoft > Windows > Sysmon > Operational**.

### 8. Find the event

Now you will see a ton of processes and we don't need that. We just need to click **Filter Current Log** and type `1` in `<All Event IDs>`. Now even with that I could not find what I needed, so I clicked **Find** and put `Encoded` and got exactly the process.

Now boom, we caught our own attack:

| Field | Value | Why it matters |
|-------|-------|----------------|
| Image | `powershell.exe` | The program that ran |
| CommandLine | `-NoProfile -EncodedCommand VwByAGkA...` | The red flag |
| ParentImage | `powershell.exe` | What launched it. In a real attack this is often Word, Excel or `wscript.exe`, which is far more suspicious |
| IntegrityLevel | High | Because my window was admin |

## Detection rule

Now we will have to write a Sigma rule in order to catch this kind of encoded commands. The rule is also saved as [`detection.yml`](detection.yml).

```yaml
title: PowerShell Encoded Command Execution
id: 9464868f-6888-4e91-bf33-f9d98022b8d0
status: experimental
description: Detects PowerShell started with -EncodedCommand (or a short form) to hide what it runs.
author: Naz
date: 2026-12-24
tags:
    - attack.execution
    - attack.t1059.001
    - attack.defense-evasion
    - attack.t1027.010
logsource:
    product: windows
    category: process_creation
detection:
    selection_img:
        - Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        - OriginalFileName:
            - 'PowerShell.EXE'
            - 'pwsh.dll'
    selection_cli:
        CommandLine|contains:
            - ' -EncodedCommand '
            - ' -enc '
            - ' -e '
    condition: selection_img and selection_cli
falsepositives:
    - Some admin tools and SCCM scripts use encoded commands legitimately
level: medium
```

> Okay, now yes it is written. Now we cannot directly run this in an actual application. We must use this by converting this into a query for whatever SIEM we have, and the SIEM runs it.
