# Email Header Forensics & SMTP Envelope Analysis

## Objective
Investigate how email spoofing works at the protocol level and demonstrate how SOC analysts differentiate between a forged **Display Header (`From:`)** and the true **SMTP Envelope (`MAIL FROM` / `Return-Path:`)** using local SMTP capture tools and real-world email header analyzers.

---

## Tools Used
* **Papercut SMTP (v8.2.1):** Local dummy SMTP server used to capture raw email submissions.
* **Windows PowerShell (`Net.Sockets.TcpClient`):** Used to manually execute raw SMTP handshake commands (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`).
* **Gmail ("Show Original"):** Used to extract raw RFC 5322 email headers and authentication records.
* **Google Admin Toolbox (Messageheader):** Used to parse hop-by-hop relay paths, server delays, and cryptographic signatures.

---

## Lab Breakdown

### Part 1: Simulating SMTP Envelope vs. Header Mismatch (Local Lab)
Using a raw TCP connection to Papercut SMTP on `127.0.0.1:25`, an email was transmitted where the **SMTP Envelope** did not match the **Display Header**:
* **SMTP Envelope (`MAIL FROM`):** `<bounce@attacker-domain.net>` (Used by receiving mail servers for SPF checks and bounce routing).
* **Display Header (`From:`):** `"CEO Name" <ceo@company.com>` (Rendered by the victim's email client).
* **Reply-To Header:** `<attacker@gmail.com>` (Redirects victim replies to the attacker).

**Key Takeaway:** Because the `From:` header is transmitted inside the `DATA` payload as plain text, any sender can forge it. Mail servers rely on the SMTP envelope (`Return-Path:`) and DNS authentication records (SPF, DKIM, DMARC) to verify legitimacy.

---

### Part 2: Real-World Header & Relay Path Investigation
To observe how production mail servers record the SMTP envelope, raw headers were extracted via Gmail's **Show Original** feature and analyzed using **Google Admin Toolbox Messageheader**.

#### 1. Identifying the SMTP Envelope (`Return-Path`)
* **Marketing / Bulk Mail (`ActiveCampaign`):** Uses Variable Envelope Return Path (VERP) tracking (`bounce-1971381-...@https://acemsc1.com`) in `Return-Path:` while displaying `<contact@individualogist.com>` in `From:`. Validated as legitimate via `DKIM-Signature` (`d=individualogist.com`).
* **Government Transactional Mail (`sampark.gov.in`):** Shows clean domain alignment where both `Return-Path:` and `From:` match (`<no-reply@sampark.gov.in>`).

#### 2. Hop-by-Hop Routing Analysis (Bottom-to-Top)
Analyzing the `Received:` headers reconstructed the exact path of the message:
1. **Hop 0 (Origin):** `localhost (127.0.0.1)` → `cassandra1.nic.in` (Application generated email via JavaMail).
2. **Hop 1 (Internal Relay):** `cassandra1.nic.in (192.168.255.11)` → `vastu172172.nic.in` (Transferred across NIC's internal network).
3. **Hop 2 (External Hand-off):** `vastu172172.nic.in (164.100.172.146)` → `mx.google.com` over `ESMTPS` (TLS 1.3), showing an ~12-minute outbound queue delay before delivery.

#### 3. Authentication Verdict
* **SPF:** `PASS` — Sending IP `164.100.172.146` is authorized in `sampark.gov.in` DNS records.
* **DKIM:** `PASS` — Cryptographic signature (`s=sampark1`) verified integrity in transit.
* **DMARC:** `PASS` (`p=QUARANTINE`) — Envelope and header domains are aligned.

---

## SOC Analyst Takeaways
1. **Never trust the `From:` field alone** during phishing triage.
2. **Inspect `Return-Path:` and `smtp.mailfrom`** to uncover the true envelope sender domain.
3. **Read `Received:` headers from bottom to top** to trace the originating mail server and IP address.
4. **Verify `Authentication-Results`** (`SPF`, `DKIM`, `DMARC`) to determine whether a third-party mail relay is legitimately authorized to send on behalf of the brand.
