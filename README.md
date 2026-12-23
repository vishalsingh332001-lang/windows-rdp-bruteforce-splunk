# **Windows RDP Brute-Force & Account Compromise Investigation**

## **What Happened**
I saw a spike in failed login alerts (`Event ID 4625`) coming from `DC01.corp.local` over a short 4-minute window. I pulled the logs in Splunk to check if it was just a misconfigured service account or an external brute-force attack, and ended up finding a successful RDP login followed by post-login recon commands.

## **Logs & Tools Used**
* **SIEM:** Splunk Enterprise
* **Windows Logs:** Security Event Logs (`4625`, `4624`, `4740`) and Sysmon (`Event ID 1`)
* **OSINT:** AbuseIPDB

---

## **Investigation Notes**

### 1. Looking at the failed logins (Event ID 4625)
First thing I did was group the failed logins by source IP, username, and logon type to see where they were coming from.

<img width="1270" height="543" alt="Splunk Event ID 4625 results showing 142 failed RDP logins each for Administrator, admin, and backup_svc from 45.134.26.18" src="https://github.com/user-attachments/assets/0431bef9-0865-48e1-918c-33131d548d53" />

```spl
index=windows EventCode=4625
| stats count by src_ip, TargetUserName, Logon_Type
```

*(Quick note: `src_ip` works here because of CIM mapping. On raw Windows logs, look for `IpAddress` instead.)*

All 426 failed attempts came from one outside IP, `45.134.26.18`, over Logon Type 10 (RDP). It went after `Administrator`, `admin`, and `backup_svc` with 142 tries each.

### 2. Checking the IP on AbuseIPDB
I plugged `45.134.26.18` into AbuseIPDB to see if others had already flagged it.

<img width="1294" height="720" alt="AbuseIPDB report for 45.134.26.18 showing 100% abuse confidence score across 384 reports" src="https://github.com/user-attachments/assets/b68302d8-9b12-400d-a59c-7727d3ea80fd" />

It came back with a 100% abuse confidence score across 384 reports. The ISP is Serverel Inc. (data center / web hosting), and recent comments all call out RDP brute-forcing and port scanning.

### 3. Checking for lockouts and successful logins (Event IDs 4740 & 4624)
Next, I wanted to know if any accounts got locked out or if one of those guesses worked.

<img width="1297" height="475" alt="Splunk results showing Administrator lockout (4740) and backup_svc RDP login (4624)" src="https://github.com/user-attachments/assets/fb372f00-5ab7-460d-a112-9e3785dae74a" />

```spl
index=windows ((EventCode=4624 src_ip="45.134.26.18") OR EventCode=4740)
| table _time, EventCode, TargetUserName, src_ip, Caller_Computer_Name, Logon_Type
```

*(I kept `4740` outside the `src_ip` filter because Windows lockout events don't log a source IP, only `Caller_Computer_Name`. Filtering by `src_ip` drops them.)*

* **14:19:02** - `Administrator` got locked out (`Event ID 4740`).
* **14:22:19** - `CORP\backup_svc` logged in successfully over RDP (`Event ID 4624`, `Logon_Type=10`) from `45.134.26.18`.

### 4. Checking what happened after login (Sysmon Event ID 1)
Since `backup_svc` was compromised, I checked Sysmon process creation logs on `DC01.corp.local` right after `14:22:19` to see what the attacker ran.

<img width="1279" height="415" alt="Sysmon Event ID 1 logs showing whoami and net group Domain Admins commands run by backup_svc" src="https://github.com/user-attachments/assets/ac79a352-417d-495d-b939-d43c8534236c" />

```spl
index=sysmon EventCode=1 User="*backup_svc*"
| table _time, ComputerName, Image, CommandLine, ParentImage
```

* **14:22:34** - Opened `cmd.exe` and ran `whoami /priv`.
* **14:22:48** - Ran `net group "Domain Admins" /domain` to look up who has domain admin rights.

---

## IOCs
* Attacker IP: `45.134.26.18`
* Compromised account: `CORP\backup_svc`
* Target host: `DC01.corp.local`
* Commands run: `whoami /priv`, `net group "Domain Admins" /domain`

## What I Did
Verdict: **True Positive** (external RDP brute-force leading to account compromise and quick recon; MITRE `T1110.001`, `T1078`, `T1033`, `T1069.002`).

* Blocked `45.134.26.18` at the perimeter firewall.
* Disabled `backup_svc` in Active Directory and dropped active RDP sessions on `DC01.corp.local`.
* Escalated to Tier 2 for host isolation and a password reset.

## Notes for Later
A few fixes worth making so this doesn't happen again: pull TCP 3389 off the public internet (put RDP behind VPN and MFA), block service accounts like `backup_svc` from interactive RDP logins, and rotate/lock down service account passwords. Setting up a Splunk alert for a spike in `4625` RDP failures followed by a `4624` from the same IP would also catch this a lot sooner.
