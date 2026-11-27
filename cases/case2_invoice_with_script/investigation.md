# Phishing investigation: case2_invoice_with_script/email.eml

_Filled in automatically from the email. Blank cells and the verdict need a human._

## 1. Header facts

| Field | Value |
|---|---|
| From | Accounts Receivable <accounts@global-vendor-pay.example> |
| Reply-To | - |
| Return-Path | <accounts@global-vendor-pay.example> |
| To | finance@corp.example |
| Subject | Overdue invoice 8812: final notice |
| Date | Fri, 13 Mar 2026 09:12:44 +0000 |
| Message-ID | <case2@global-vendor-pay.example> |
| Public IPs in Received chain | 198.51.100.61 |

Received chain (oldest first):

1. from smtp.global-vendor-pay.example (unknown [198.51.100.61]) by mx.corp.example with ESMTP; Fri, 13 Mar 2026 09:12:44 +0000
2. from mx.corp.example ([10.0.0.5]) by mail.corp.example with ESMTP; Fri, 13 Mar 2026 09:12:44 +0000

## 2. Sender and authentication checks

| Check | Result | Observation |
|---|---|---|
| From vs Reply-To | OK | No Reply-To header. |
| From vs Return-Path | OK | Same domain (global-vendor-pay.example). |
| Display name vs address | OK | Display name 'Accounts Receivable'. |
| Executive name on a free mailbox | OK | Not detected. |
| Sender domain look-alike | OK | No brand imitation detected. |
| SPF | SUSPICIOUS | result = softfail |
| DKIM | SUSPICIOUS | result = none |
| DMARC | SUSPICIOUS | result = none |

## 3. Domains and links

| Domain | Seen in | Automatic notes | Domain age (WHOIS) | VirusTotal / urlscan |
|---|---|---|---|---|
| global-vendor-pay.example | From, Return-Path | - |  |  |

No links found.

## 4. Attachments

| File | Type | Size | SHA-256 | Notes | VirusTotal (by hash) |
|---|---|---|---|---|---|
| Invoice_8812.pdf.js | application/octet-stream | 36 | `fa05ad3c9b700aad8ef67f1bad458eac9c9ea17e19ec1d6ecb0920f484cbf693` | double extension |  |
| Statement.zip | application/zip | 37 | `f15f6bf047db26a9f3b2895b213a6f1b4368f32ee09bb2cf12c5cd68c8d88127` | archive (may hide contents) |  |

## 5. Content cues

- Pressure / credential words found: final notice, immediately, invoice, overdue, payment
- [ ] Was the user expecting this email?
- [ ] Does the request fit how this sender normally behaves?
- [ ] Does it ask for credentials, payment, gift cards or secrecy?

## 6. Blast radius (search the mail gateway and proxy)

- Other recipients: 
- Users who **opened** it: 
- Users who **clicked** a link: 
- Users who **entered credentials / opened the attachment**:

## Analyst conclusion

**Verdict: PHISHING / MALWARE DELIVERY. Severity P2.**

Evidence, strongest first:
1. `Invoice_8812.pdf.js` is a **script disguised as a PDF** with a double extension.
2. A second attachment is a ZIP (archives can hide contents from scanners).
3. SPF = softfail, DKIM = none, DMARC = none: no authentication backs the sender.
4. Pressure language: "final notice", "overdue", "immediately", sent to the finance mailbox.

What this teaches: the sender domain is **not** a brand look-alike, and the email has no links. A tool that only checks for look-alike domains would miss it. Attachment checks and authentication results catch it.

The attachments in this case are text placeholders. In a real case, never open the file on a normal machine: hash it, search the hash, and detonate it in a sandbox.

Domain age, VirusTotal and urlscan lookups were **not performed**: the case is synthetic and `.example` domains are reserved (they can never be registered or looked up). In a real case, do these before closing.

**Actions (real case):** purge, block the sender domain, search endpoint logs for the file name or hash, and isolate any host where it was opened.
