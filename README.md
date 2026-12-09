 # SOC Incident Triage Lab: Investigating Windows Failed Logons (Event ID 4625)
 
*Analyst:* Khanya Fani
*Tools Used:* Windows Event Viewer (Security Logs), MITRE ATT&CK Framework
*Focus:* Tier-1 Alert Triage, False Positive vs. True Positive Differentiation
 
---
 
## 1. Objective
 
In a Security Operations Centre (SOC), failed authentication alerts are among the highest-volume events analysts review daily. The goal of this lab was to filter Windows Security logs for *Event ID 4625 (An account failed to log on)* and distinguish between an ordinary user password typo (benign false positive) and a rapid credential-guessing pattern (simulated brute-force activity).
 
---
 
## 2. Investigation Methodology & Evidence
 
### Phase 1: Baseline Investigation (Benign User Typo)
 
• *Filter Applied:* `Log: Security | Event ID: 4625`
• *Key Fields Examined:*
  • *Logon Type:* `2` (Interactive — physical access via local keyboard, ruling out remote network/RDP intrusion such as Logon Type 3 or 10)
  • *Sub Status Code:* `0xC000006A` (Valid username entered with an incorrect password)
  • *Frequency:* Two isolated events separated by 13 days (2026/11/19 and 2026/12/02)
• *Analyst Verdict (Phase 1):*
  *Benign / False Positive.*
  Isolated occurrence, valid account name, and local interactive logon confirm routine user error requiring no escalation.
 
![Benign User Typo Event 4625]
(Screenshot%202026-12-09%20094429.png)
 
---
 
### Phase 2: Controlled Brute-Force Simulation
 
• *Simulation:* Conducted rapid consecutive failed logon attempts on the local workstation to replicate credential-guessing behavior.
• *Log Findings:* Refreshing the Event ID 4625 filter revealed a cluster of *4 consecutive failures within 22 seconds* (09:45:23 to 09:45:45), contrasting sharply with the isolated baseline events.
• *MITRE ATT&CK Mapping:*
  *T1110 – Brute Force* (Credential Access)
• *Analyst Verdict (Phase 2):*
  *Suspicious / True Positive Pattern.*
  In a production enterprise environment, a burst of Event ID 4625 failures within seconds warrants immediate SOC escalation, account lockout verification, and source host/IP correlation.
 
![Simulated Brute Force Event 4625]
(Screenshot%202026-12-09%20094729.png)
 
---
 
## 3. Key Takeaways & Remediation Recommendations
 
1. *Context Over Raw Counts:*
   Always inspect Logon Type, Sub Status, and timestamp clustering before closing or escalating an Event 4625 alert.
 
2. *Account Lockout Policy:*
   Enforce threshold-based account lockouts (e.g., 5 failed attempts within 15 minutes) via Group Policy to mitigate automated password guessing.
 
3. *SIEM Correlation:*
   Forward Windows Security logs to a SIEM (such as Splunk) to trigger automated alerts when EventCode=4625 exceeds a defined threshold per user or source IP.
