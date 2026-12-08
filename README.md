# **Windows RDP Brute-Force & Account Compromise Investigation**

## **What Happened**
I saw a spike in failed login alerts (`Event ID 4625`) coming from `DC01.corp.local` over a short 4-minute window. I pulled the logs in Splunk to check if it was just a misconfigured service account or an external brute-force attack, and ended up finding a successful RDP login followed by post-login recon commands.

## **Logs & Tools Used**
* **SIEM:** Splunk Enterprise
* **Windows Logs:** Security Event Logs (`4625`, `4624`, `4740`) and Sysmon (`Event ID 1`)
* **OSINT:** AbuseIPDB

---

## **Investigation Notes**

### **1. Checking the Failed Login Spike (Event ID 4625)**
First thing I did was group the failed logins by source IP, target username, and logon type to see where the traffic was coming from:
<img width="1270" height="543" alt="splunk" src="https://github.com/user-attachments/assets/0431bef9-0865-48e1-918c-33131d548d53" />

index=windows EventCode=4625
| stats count by src_ip, TargetUserName, Logon_Type
All failed attempts came from one external IP: 45.134.26.18

They all used Logon Type 10 (Remote Desktop / RDP)

The attacker hit Administrator, admin, and backup_svc with 142 failed attempts each

2. Checking IP Reputation on AbuseIPDB
I ran 45.134.26.18 through AbuseIPDB to confirm if it was a known scanner:

<img width="1294" height="720" alt="AB" src="https://github.com/user-attachments/assets/b68302d8-9b12-400d-a59c-7727d3ea80fd" />

Abuse Confidence Score: 100% (384 reports)

ISP / Usage: Serverel Inc. (Data Center / Web Hosting)

Recent reports all mentioned RDP brute-forcing and port scanning
3. Checking for Lockouts and Successful Logins (Event IDs 4740 & 4624)
Next, I checked if any accounts got locked out or if the attacker actually guessed a password:

<img width="1297" height="475" alt="WhatsApp Image 2026-12-08 at 2 41 01 PM" src="https://github.com/user-attachments/assets/fb372f00-5ab7-460d-a112-9e3785dae74a" />

Splunk SPL
index=windows (EventCode=4624 OR EventCode=4740) src_ip="45.134.26.18"
| table _time, EventCode, TargetUserName, src_ip, Logon_Type
14:19:02 — Administrator got locked out (Event ID 4740)

14:22:19 — backup_svc had a successful RDP login (Event ID 4624, Logon_Type=10) from 45.134.26.18

4. Checking Post-Login Commands (Sysmon Event ID 1)
Since backup_svc was compromised, I checked Sysmon process creation logs on DC01.corp.local right after 14:22:19 to see what the attacker ran:
<img width="1279" height="415" alt="WhatsApp Image 2026-12-08 at 2 59 58 PM" src="https://github.com/user-attachments/assets/ac79a352-417d-495d-b939-d43c8534236c" />

Splunk SPL
index=sysmon EventCode=1 User="*backup_svc*"
| table _time, ComputerName, Image, CommandLine, ParentImage
14:22:34 — Spawned cmd.exe and ran whoami /priv

14:22:48 — Ran net group "Domain Admins" /domain to enumerate domain admins

IOCs Found
Attacker IP: 45.134.26.18

Compromised Account: CORP\backup_svc

Target Server: DC01.corp.local

Commands Executed: whoami /priv, net group "Domain Admins" /domain

Actions Taken
Verdict: True Positive — External RDP brute-force leading to account compromise (T1110.001, T1078).

Blocked 45.134.26.18 on the perimeter firewall.

Disabled the backup_svc account in Active Directory and killed active RDP sessions on DC01.corp.local.

Escalated to Tier 2 for host isolation and password rese
