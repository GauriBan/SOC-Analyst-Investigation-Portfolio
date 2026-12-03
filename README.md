# 🛡️ SOC Analyst L1 Investigation Portfolio

Welcome to my **Security Operations Center (SOC) Analyst Investigation Portfolio**. This repository contains **6 end-to-end blue team incident investigations**, covering phishing email triage, network packet analysis (`.pcap`), cloud identity compromise, and Windows endpoint threat detection.

Each investigation follows real-world **NIST Incident Response (SP 800-61)** methodology, maps attacker behavior to the **MITRE ATT&CK** framework, and provides actionable containment and remediation steps.

---

## 📂 Portfolio Projects Index

| # | Investigation Title | Tools & Log Sources | Key IOCs / Event IDs | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| **01** | [**Credential Harvesting Phishing Analysis**](./01-Phishing-Email-Analysis) | Raw `.eml` Header, HTML Source, URLScan, VirusTotal | `SPF/DMARC Fail`, Typosquatting (`micr0soft`), `203[.]0[.]113[.]45` | `T1566.002` (Spearphishing Link) |
| **02** | [**Unauthorized IRC & C2 Traffic Analysis**](./02-Wireshark-PCAP-Analysis) | Wireshark (`SkypeIRC.cap`), DNS & TCP Stream | Internal `192.168.1.2` ➔ External `212[.]204[.]214[.]114` (`TCP/6667`) | `T1071` / `T1571` (Non-Standard Port) |
| **03** | [**Cloud Identity Compromise (Impossible Travel)**](./03-Cloud-Identity-Compromise) | Microsoft Entra ID (Azure AD) Sign-in JSON Logs | Mumbai (`103.21.124.55`) to Frankfurt (`185[.]220[.]101[.]34`) in 14 mins, MFA Fatigue | `T1078.004` & `T1621` (MFA Request Gen) |
| **04** | [**Windows Account Brute-Force & Lockout**](./04-Windows-BruteForce-Investigation) | Windows Security Event Logs (`Event Viewer`) | `Event ID 4625` (10 Failed Logons), `Event ID 4740` (Account Lockout), `4624` | `T1110` (Brute Force) |
| **05** | [**Obfuscated Encoded PowerShell Execution**](./05-Encoded-PowerShell-Investigation) | Windows PowerShell Operational Logs (`ConsoleHost`) | `Event ID 400`, Base64 `-enc` payload de-obfuscation (`Start-Process calc.exe`) | `T1059.001` & `T1027` (Obfuscation) |
| **06** | [**Malware Persistence via Registry Run Key**](./06-Malware-Registry-Persistence) | Windows Event Logs (`4688`) & Live Registry (`regedit`) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`SystemUpdater`) | `T1547.001` (Registry Run Keys) |

---

## 🛠️ Core Technical Skills Demonstrated
- **Alert Triage & Log Analysis:** Windows Security & PowerShell Event Logs (`4624`, `4625`, `4688`, `4740`, `400`), Linux Auth Logs, JSON Cloud Sign-in Logs.
- **Network Security & Packet Analysis:** Wireshark (`dns`, `irc`, `http`, `tcp.stream`), OSI/TCP-IP Protocols, Port & IP Reputation Analysis.
- **Phishing & Threat Intelligence:** Email Header Forensics (`SPF`, `DKIM`, `DMARC`, `Return-Path`), Safe URL/Hash Triage (`VirusTotal`, `URLScan.io`, `AbuseIPDB`), IOC Defanging.
- **Frameworks & Incident Response:** NIST SP 800-61 Lifecycle (Preparation, Detection & Analysis, Containment, Eradication, Recovery), MITRE ATT&CK Mapping.

---

## 📌 Note on Safety & Ethics
All attack simulations (Brute-Force, Encoded PowerShell, and Registry Persistence) were conducted in a controlled local lab environment using harmless test payloads (`calc.exe` and dummy batch scripts) strictly for defensive learning and blue-team documentation.
