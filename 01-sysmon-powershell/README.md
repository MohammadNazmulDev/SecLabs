# 01: Detecting encoded PowerShell with Sysmon

Goal: Run a harmless encoded PowerShell command, find it in the System logs, and write a Sigma rule to catch it. 

A Sigma rule is a small text file -> YAML that describes what suspicious activity looks like in logs. You write it once, then convert it into a search for Splunk, Elastic, Sentinel and others. Think of it as YARA, but for logs instead of files.

MITRE ATT&CK is a free public catalog of how real attackers operate, built from real-world incidents. It gives everyone in security the same names and IDs for the same behavior.

**MITRE ATT&CK:** T1059.001 - PowerShell, T1027.010 - Command Obfuscation.

## Setup

