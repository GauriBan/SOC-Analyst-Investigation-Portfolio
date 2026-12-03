# Cloud Identity Investigation: Impossible Travel & MFA Fatigue Attack

## 1. Incident Summary
- **Alert / Case Type:** Impossible Travel & MFA Bombing (Account Compromise)
- **Log Source:** Microsoft Entra ID (Azure AD) Sign-in Logs (`entra_signin_logs.json`)
- **Target Account:** `rohit.sharma@corp.example`
- **Legitimate Location / IP:** Mumbai, India (`103.21.124.55`)
- **Malicious Location / IP:** Frankfurt, Germany (`185.220.101.34`)
- **Verdict:** **True Positive (Confirmed Account Compromise)**

---

## 2. Timeline & Log Analysis
1. **`09:00:10 UTC` (Baseline Legitimate Login):** User logged in successfully from Mumbai, India (`103.21.124.55`) on a known corporate `Windows 11` device.
2. **`09:12:05 UTC` (Suspicious Foreign Login Attempt):** Failed login attempt from Frankfurt, Germany (`185.220.101.34`) using an unrecognized `Linux` device.
3. **`09:12:40 UTC` (MFA Rejection):** Attacker entered valid credentials, triggering an MFA prompt, which the user explicitly denied (`MFA Denied`).
4. **`09:14:15 UTC` (Successful Compromise via MFA Fatigue):** Within 14 minutes of the Mumbai login, the attacker succeeded from Germany after the user approved a repeated MFA prompt (`MFA Approved`).

---

## 3. Indicators of Compromise (IOCs)
- **Compromised User:** `rohit.sharma@corp.example`
- **Attacker IP:** `185[.]220[.]101[.]34` (Frankfurt, Germany)
- **Suspicious User-Agent / OS:** `Linux - Unknown Browser`

---

## 4. MITRE ATT&CK Mapping
- **Tactic:** Initial Access (`TA0001`) & Credential Access (`TA0006`)
- **Techniques:** 
  - Valid Accounts: Cloud Accounts (`T1078.004`)
  - Multi-Factor Authentication Request Generation (`T1621`)

---

## 5. Containment & Remediation Recommendations
1. **Revoke Active Sessions:** Immediately revoke all active Entra ID refresh tokens and sign-in sessions for `rohit.sharma@corp.example`.
2. **Force Password Reset:** Reset the compromised user's password immediately.
3. **Block Attacker IP:** Add `185.220.101.34` to Conditional Access Named Locations (Blocked IPs).
4. **Harden MFA:** Migrate from push-notification MFA to phishing-resistant MFA (FIDO2 / Number Matching) to prevent MFA Fatigue attacks.
5. **Audit Post-Login Activity:** Review Unified Audit Logs / Exchange rules to ensure the attacker did not create malicious inbox forwarding rules or register new MFA devices.

