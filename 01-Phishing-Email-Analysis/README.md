# Incident Investigation Report: Credential Harvesting Phishing Email

## 1. Incident Summary
- **Alert / Case Type:** Phishing / Credential Harvesting Attempt
- **Target User:** `employee@corp.example`
- **Date & Time:** Fri, 13 Mar 2026 08:01:12 +0000
- **Verdict:** **True Positive (Malicious Phishing Email)**

---

## 2. Email Header Analysis
Analyzing the raw `.eml` file (`phish_credential_harvest.eml`) revealed multiple spoofing and authentication anomalies:

| Header Field | Observed Value | Investigation Finding |
| :--- | :--- | :--- |
| **From** | `Microsoft Account Team <no-reply@micr0soft-account-verify.example>` | **Typosquatting:** Uses `0` instead of `o` in `micr0soft` to impersonate Microsoft. |
| **Return-Path** | `<bounce@mailer.badhost.example>` | Mismatches the `From` address; points to an untrusted external mail server. |
| **Reply-To** | `helpdesk-support@mail-secure-help.example` | Suspicious third domain used to capture victim replies. |
| **Received (Origin IP)** | `203.0.113.77` (`mailer.badhost.example`) | External, unverified sending server IP. |
| **SPF / DKIM / DMARC** | `spf=fail`, `dkim=none`, `dmarc=fail` | Complete email authentication failure, confirming domain spoofing. |

---

## 3. Body & URL Analysis
- **Social Engineering Tactics:** The email creates false urgency (*"your password expires today"*, *"account will be suspended"*) to trick the user into clicking immediately.
- **Hidden Malicious Links (HTML `href`):**
  1. Displayed text shows legitimate `https://microsoftonline.com`, but redirects to `http://micr0soft-account-verify.example` (pre-filling the victim's username).
  2. *"Keep my password"* button points directly to a raw, unencrypted IP address: `http://203.0.113.45/secure/login`.

---

## 4. Indicators of Compromise (IOCs)
- **Sender IPs:** `203.0.113.77`, `203.0.113.45`
- **Malicious Domains:** `micr0soft-account-verify.example`, `mailer.badhost.example`, `mail-secure-help.example`
- **Malicious URLs (Defanged):** 
  - `hxxp://203[.]0[.]113[.]45/secure/login`
  - `hxxp://micr0soft-account-verify[.]example/login?u=employee`

---

## 5. MITRE ATT&CK Mapping
- **Tactic:** Initial Access (TA0001)
- **Technique:** Phishing: Spearphishing Link (`T1566.002`)

---

## 6. Containment & Remediation Recommendations
1. **Block IOCs:** Block sender domains and IPs (`203.0.113.77`, `203.0.113.45`) at the Email Gateway and Firewall/Proxy level.
2. **Email Purge:** Search and delete similar emails from all employee mailboxes using the `Subject` and `Message-ID`.
3. **User & Credential Check:** Verify via Proxy/DNS logs if `employee@corp.example` clicked the link. If clicked, immediately reset their password and revoke active sessions.
4. **DMARC Enforcement:** Enforce strict DMARC policy (`p=reject`) to prevent spoofed emails from reaching inboxes.
