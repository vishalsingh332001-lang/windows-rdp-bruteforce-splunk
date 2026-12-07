# windows-rdp-bruteforce-splunk
SOC L1 investigation of a simulated Active Directory RDP brute-force attack using Splunk, Windows Event Logs (4625, 4624, 4740), and Sysmon.

# Active Directory Brute-Force & Suspicious RDP Login Investigation

## Overview
This project documents a Tier 1 SOC investigation into a spike of failed login alerts on a Windows Server. The goal was to figure out if it was just a user forgetting their password, a misconfigured service account, or an actual brute-force attack that led to a compromise.

## Tools & Log Sources
* **SIEM:** Splunk Enterprise
* **Logs Analyzed:** Windows Security Event Logs (`4625`, `4624`, `4740`) and Sysmon (`Event ID 1` – Process Creation)
* **Threat Intel:** AbuseIPDB, VirusTotal

---

## Investigation Steps

### 1. Checking the Failed Login Spike (Event ID 4625)
Started by running a Splunk query to see which source IP and usernames were generating the most failed logins over the last hour.

```spl
index=windows EventCode=4625
| stats count by src_ip, TargetUserName, Logon_Type
| sort -count


Findings:

Source IP 45.134.26.18 generated 142 failed login attempts in 4 minutes.

Almost all attempts used Logon Type 10 (Remote Desktop / RDP) and targeted common accounts (Administrator, admin, backup_svc).

Checked 45.134.26.18 on AbuseIPDB — flagged with a 100% confidence score for SSH/RDP scanning.

2. Checking for Account Lockouts & Successful Logins (Event ID 4740 & 4624)
Next, I checked if any account actually got locked out or if the attacker managed to guess a valid password.

Splunk SPL
index=windows (EventCode=4624 OR EventCode=4740) src_ip="45.134.26.18"
| table _time, EventCode, TargetUserName, src_ip, Logon_Type
Findings:

Administrator was locked out (Event ID 4740).

Critical finding: One successful RDP login (Event ID 4624, Logon Type 10) occurred for backup_svc from 45.134.26.18 at 14:22:19 UTC.

3. Checking Post-Login Activity (Sysmon Event ID 1)
Since the attacker got in, I checked Sysmon process creation logs for backup_svc right after 14:22:19 UTC to see what they ran.

Splunk SPL
index=sysmon EventCode=1 User="*backup_svc*"
| table _time, ComputerName, Image, CommandLine, ParentImage
Findings:

Within 30 seconds of logging in, the session spawned cmd.exe and ran whoami /priv and net group "Domain Admins" /domain.

Confirmed this was an active, hands-on-keyboard compromise and not a false positive.

Verdict & Actions Taken
Verdict: True Positive – RDP Brute-Force resulting in Account Compromise (MITRE ATT&CK: T1110.001 & T1078).

L1 Actions:

Blocked 45.134.26.18 on the perimeter firewall.

Disabled the backup_svc account in Active Directory to cut off active access.

Escalated to SOC Tier 2 with the full timeline and Sysmon logs for host isolation and deeper forensic review.
