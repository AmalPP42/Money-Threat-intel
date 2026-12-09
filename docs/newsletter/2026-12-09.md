# 🛡️ Daily Threat Intel — December 09, 2026

> **Automated daily briefing** covering the most critical cybersecurity 
> threats from 9 leading security news sources.

---

## 📊 Analyst Briefing

📊 15 threats detected today.
🔴 CRITICAL (9): Researchers Chain Four gVisor Flaws to Escape Container Sandbox and Gain Host Root | Critical ASP.NET NemesIIS Flaw Draws Exploitation Attempts Just Hours After Disclosure | Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts
🟠 HIGH (5): New TURNTAG Malware Alters Alarm and Safety Settings on Internet-Exposed Rockwell PLCs | The Top 5 Predictions for AI Penetration Testing in 2027 | Bare metal host Latitude.sh breach led to customer server hacks
⚠️ Review all articles below and patch accordingly.

---

## 🔍 Top Threats

### 🔴 Researchers Chain Four gVisor Flaws to Escape Container Sandbox and Gain Host Root

- **Source**: The Hacker News
- **Severity**: CRITICAL
- **MITRE Tactics**: Execution
- **Keywords**: vulnerability, rce
- **Link**: [https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html](https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html)

Four vulnerabilities in gVisor, the open-source sandbox created by Google to run untrusted code, let a malicious container image break out and run code as root on the host machine, researchers at the vulnerability discovery platform Xint said yesterday.

The escape worked in gVisor's default configu

---

### 🔴 Critical ASP.NET NemesIIS Flaw Draws Exploitation Attempts Just Hours After Disclosure

- **Source**: The Hacker News
- **Severity**: CRITICAL
- **MITRE Tactics**: Initial Access, Execution
- **Keywords**: exploit, vulnerability, cve-, remote code execution
- **Link**: [https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-draws.html](https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-draws.html)

A newly patched critical security flaw impacting classic ASP.NET is already witnessing active exploitation efforts in the wild, less than 24 hours of public disclosure.

The vulnerability in question is CVE-2026-142748 (CVSS score: 9.8), a case of unauthenticated remote code execution affecting Micr

---

### 🔴 Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts

- **Source**: The Hacker News
- **Severity**: CRITICAL
- **MITRE Tactics**: Initial Access, Execution
- **Keywords**: rce, supply chain
- **Link**: [https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html](https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html)

Cybersecurity researchers have disclosed details of a software supply chain attack targeting the ExtendThemes ecosystem by poisoning the notification feeds associated with eight WordPress plugins to run malicious JavaScript and create rogue administrator accounts.

"The attackers did not modify plug

---

### 🔴 IIS2Bleed: Researchers Turn 7.5-Rated Windows Flaw Into Unauthenticated RCE on IIS Servers

- **Source**: The Hacker News
- **Severity**: CRITICAL
- **MITRE Tactics**: Execution
- **Keywords**: rce
- **Link**: [https://thehackernews.com/2026/12/iis2bleed-researchers-turn-75-rated.html](https://thehackernews.com/2026/12/iis2bleed-researchers-turn-75-rated.html)

A flaw in HTTP.sys, the Windows driver that answers web requests for IIS, can leak a server's memory to anyone who can reach it over the network.

Researchers at the security companies HWG Sababa and Equixly demonstrated in a lab that the leak can expose an ASP.NET application's cryptographic keys, 

---

### 🔴 Windows IIS2Bleed flaw lets hackers steal ASP.NET keys, gain RCE

- **Source**: BleepingComputer
- **Severity**: CRITICAL
- **MITRE Tactics**: Execution
- **Keywords**: vulnerability, cve-, remote code execution, rce
- **Link**: [https://www.bleepingcomputer.com/news/security/windows-iis2bleed-flaw-lets-hackers-steal-aspnet-keys-gain-rce/](https://www.bleepingcomputer.com/news/security/windows-iis2bleed-flaw-lets-hackers-steal-aspnet-keys-gain-rce/)

A new vulnerability dubbed IIS2Bleed (CVE-2026-145705) in Microsoft Windows allows unauthenticated remote attackers to read server memory and steal sensitive data, potentially leading to remote code execution (RCE) under certain IIS/ASP.NET configurations. [...]

---

### 🔴 Emperador ransomware uses new SystemKiller tool to disable security

- **Source**: BleepingComputer
- **Severity**: CRITICAL
- **MITRE Tactics**: Impact
- **Keywords**: ransomware
- **Link**: [https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/](https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/)

A relatively new ransomware group called Emperador is using a Microsoft-signed, custom tool called SystemKiller that can disable security products from 30 vendors before encrypting files. [...]

---

### 🔴 Ivanti warns of max-severity ITSM remote code execution flaw

- **Source**: BleepingComputer
- **Severity**: CRITICAL
- **MITRE Tactics**: Initial Access, Execution
- **Keywords**: exploit, remote code execution
- **Link**: [https://www.bleepingcomputer.com/news/security/ivanti-warns-of-max-severity-itsm-remote-code-execution-flaw/](https://www.bleepingcomputer.com/news/security/ivanti-warns-of-max-severity-itsm-remote-code-execution-flaw/)

​Ivanti has patched a maximum-severity flaw in its IT Service Management (ITSM) platforms that can be exploited to gain remote code execution on unpatched systems. [...]

---

### 🔴 Microsoft Closes 2026 With 1,300+ Patch Tuesday Fixes

- **Source**: Dark Reading
- **Severity**: CRITICAL
- **MITRE Tactics**: Initial Access
- **Keywords**: zero-day, exploit
- **Link**: [https://www.darkreading.com/vulnerabilities-threats/microsoft-2026-1300-patch-tuesday-fixes](https://www.darkreading.com/vulnerabilities-threats/microsoft-2026-1300-patch-tuesday-fixes)

December's release included patches for two zero-days under active exploitation and a critical .NET flaw dubbed &quot;NemesIIS.&quot;

---

### 🔴 Microsoft Patches 1,300+ Flaws, Warns of Exchange Zero-Day

- **Source**: Krebs on Security
- **Severity**: CRITICAL
- **MITRE Tactics**: Initial Access
- **Keywords**: zero-day, exploit
- **Link**: [https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/](https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/)

Microsoft today released updates to plug more than 1,300 security holes in Windows and related software, the second-largest Patch Tuesday ever for Redmond. The software giant also warned that attackers are exploiting a critical, as-yet unpatched bug in Outlook Web Access to read or send email from v

---

### 🟠 New TURNTAG Malware Alters Alarm and Safety Settings on Internet-Exposed Rockwell PLCs

- **Source**: The Hacker News
- **Severity**: HIGH
- **MITRE Tactics**: Execution
- **Keywords**: malware
- **Link**: [https://thehackernews.com/2026/12/new-turntag-malware-alters-alarm-and.html](https://thehackernews.com/2026/12/new-turntag-malware-alters-alarm-and.html)

Cybersecurity researchers have disclosed details of the tenth Industrial Control Systems (ICS)-focused malware that has been used to target internet-exposed Rockwell Automation programmable logic controllers (PLCs) at water, wastewater, oil and gas, and manufacturing sites at scale.

The malware has

---
