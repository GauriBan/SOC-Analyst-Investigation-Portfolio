# Endpoint Security Investigation: Windows Brute-Force Attack (Event ID 4625, 4740 & 4624)

## 1. Incident Summary
- **Alert / Case Type:** Windows Account Brute-Force Attempt Followed by Account Lockout & Logon
- **Log Source:** Windows Security Event Logs (`Event Viewer`)
- **Host:** `LAPTOP-5I1LMBQK`
- **Target Account:** `testuser`
- **Key Event IDs Investigated:** `4625` (Failed Logon), `4740` (Account Locked Out), `4624` (Successful Logon)
- **Verdict:** **True Positive**

---

## 2. Investigation & Log Analysis
1. **Detection of Repeated Failures (`Event ID 4625`):**
   - Filtered Windows Security logs for Event ID `4625` and observed 10 consecutive failed logon attempts within a short timeframe targeting `LAPTOP-5I1LMBQK\testuser` (`Status: 0xC000006D` / `1326: The user name or password is incorrect`).
2. **Automated Defense Trigger (`Event ID 4740`):**
   - Identified `Event ID 4740` confirming that the local Windows Account Lockout Policy automatically locked `testuser` after repeated invalid password attempts (`Error 1909`).
3. **Post-Unlock Logon Verification (`Event ID 4624`):**
   - Verified `Event ID 4624` recording a successful logon once the account was re-enabled.

---

## 3. MITRE ATT&CK Mapping
- **Tactic:** Credential Access (`TA0006`)
- **Technique:** Brute Force (`T1110`)

---

## 4. Containment & Remediation Recommendations
1. **Account Lockout Policy:** Maintain strict Account Lockout Thresholds (e.g., lock account for 15–30 minutes after 5 invalid attempts) via Group Policy (`GPO`).
2. **Credential Reset:** Immediately reset the targeted account password and enforce strong password complexity.
3. **Network Restriction:** Disable external RDP (`Port 3389`) exposure and require VPN + Multi-Factor Authentication (MFA) for remote logins.
