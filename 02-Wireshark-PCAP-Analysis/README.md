# Network Traffic Investigation: Unauthorized IRC & C2 Protocol Analysis (.pcap)

## 1. Incident Summary
- **Alert / Case Type:** Unauthorized IRC Protocol & Potential C2 Channel Detection
- **Capture File Analyzed:** `SkypeIRC.cap`
- **Analysis Tool:** Wireshark
- **Internal Source Host:** `192.168.1.2`
- **External Destination IP:** `212.204.214.114` (`sterling.freenode.net`)
- **Destination Port / Protocol:** `TCP Port 6667` (IRC - Internet Relay Chat)
- **Verdict:** **True Positive (Policy Violation / Suspicious Unencrypted IRC Traffic)**

---

## 2. Investigation Methodology & Evidence

### Step 1: DNS Resolution Analysis (`dns` filter)
- Filtered DNS queries on UDP Port 53 and observed internal host `192.168.1.2` querying `sterling.freenode.net` via local DNS resolver `192.168.1.1` (Packet #9).
- Also observed reverse DNS (`PTR`) lookups for external IP `212.204.214.114` (Packet #6).

### Step 2: Protocol & Port Identification (`irc` filter)
- Filtered IRC traffic and identified sustained bi-directional TCP communication between internal host `192.168.1.2` (Source Port `2848`) and external IP `212.204.214.114` on **Destination Port `6667`**.
- **SOC Context:** IRC over Port 6667 is a high-risk protocol in enterprise environments, frequently leveraged by legacy botnets and malware for Command-and-Control (C2) communication.

### Step 3: TCP Stream Reconstruction (`tcp.stream eq 0`)
- Reconstructed the full TCP stream (`Follow -> TCP Stream`), confirming cleartext (unencrypted) IRC commands (`ISON`, `PRIVMSG`, `WHO`) exchanging user lists and channel messages (`#amarok`, `#rokymotion`) on `sterling.freenode.net`.

---

## 3. Indicators of Compromise (IOCs)
- **Internal Host IP:** `192.168.1.2`
- **External Server IP:** `212[.]204[.]214[.]114`
- **External Domain:** `sterling[.]freenode[.]net`
- **Suspicious Port:** `TCP/6667`

---

## 4. MITRE ATT&CK Mapping
- **Tactic:** Command and Control (`TA0011`)
- **Technique:** Application Layer Protocol (`T1071`) / Non-Standard Port (`T1571`)

---

## 5. Containment & Remediation Recommendations
1. **Block IRC Ports at Perimeter:** Block outbound `TCP/6667` (and `6660-6669`) on the corporate Firewall unless explicitly authorized for business use.
2. **Endpoint Investigation:** Inspect running processes and active network connections (`netstat -ano` or EDR telemetry) on host `192.168.1.2` to verify whether a legitimate chat client or a malicious binary initiated the IRC connection.
3. **DNS Sinkholing:** Add unauthorized IRC domains (`freenode[.]net`) to the corporate DNS/Web Proxy blocklist.

