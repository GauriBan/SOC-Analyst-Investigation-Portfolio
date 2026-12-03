# Endpoint Investigation: Obfuscated Encoded PowerShell Execution (Event ID 400)

## 1. Incident Summary
- **Alert / Case Type:** Suspicious Encoded PowerShell Command Execution
- **Log Source:** Windows PowerShell Operational Logs (`Event ID 400` - Engine Lifecycle)
- **Host:** `LAPTOP-5I1LMBQK`
- **Timestamp (UTC):** `2026-12-03T09:26:13.548Z`
- **Process ID (`ProcessID`):** `31168`
- **Verdict:** **True Positive (Simulated Attack / Policy Alert)**

---

## 2. HostApplication & Command-Line Analysis
1. **Detection in PowerShell Logs (`Event ID 400`):**
   - Investigated Windows PowerShell logs (`EventRecordID: 1750`) and identified a `ConsoleHost` session launched with an obfuscated Base64 argument (`-enc`) via the `HostApplication` field:
   - `HostApplication=powershell.exe -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=`
2. **Base64 De-obfuscation:**
   - **Encoded String:** `UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=`
   - **Decoded Payload (UTF-16LE):** `Start-Process calc.exe`
   - *(यहाँ अपने Event Viewer Event ID 400 का स्क्रीनशॉट लगाएं)*

---

## 3. MITRE ATT&CK Mapping
- **Tactic:** Execution (`TA0002`) & Defense Evasion (`TA0005`)
- **Technique:** Command and Scripting Interpreter: PowerShell (`T1059.001`) / Obfuscated Files or Information (`T1027`)

---

## 4. Containment & Remediation Recommendations
1. **Enable Script Block Logging:** Enable PowerShell Script Block Logging (`Event ID 4104`) across all endpoints to capture the full de-obfuscated script content automatically.
2. **Constrained Language Mode:** Enforce PowerShell Constrained Language Mode for standard non-admin users.
3. **SIEM Detection Rule:** Deploy a Sigma/SIEM rule alerting whenever `powershell.exe` is executed with `-enc` or `-EncodedCommand` flags in `HostApplication` or command-line telemetry.
