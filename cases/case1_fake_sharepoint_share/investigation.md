# Phishing investigation: case1_fake_sharepoint_share/email.eml

_Filled in automatically from the email. Blank cells and the verdict need a human._

## 1. Header facts

| Field | Value |
|---|---|
| From | SharePoint Online <noreply@sharepoint-docs-online.example> |
| Reply-To | - |
| Return-Path | <bounce@mailer.badhost.example> |
| To | employee@corp.example |
| Subject | Priya shared "Q1 Salary Revision" with you |
| Date | Fri, 13 Mar 2026 08:41:10 +0000 |
| Message-ID | <case1@sharepoint-docs-online.example> |
| Public IPs in Received chain | 203.0.113.88 |

Received chain (oldest first):

1. from mailer.badhost.example (unknown [203.0.113.88]) by mx.corp.example with ESMTP; Fri, 13 Mar 2026 08:41:10 +0000
2. from mx.corp.example ([10.0.0.5]) by mail.corp.example with ESMTP; Fri, 13 Mar 2026 08:41:10 +0000

## 2. Sender and authentication checks

| Check | Result | Observation |
|---|---|---|
| From vs Reply-To | OK | No Reply-To header. |
| From vs Return-Path | SUSPICIOUS | Bounce address domain mailer.badhost.example differs from sharepoint-docs-online.example. |
| Display name vs address | OK | Display name 'SharePoint Online'. |
| Executive name on a free mailbox | OK | Not detected. |
| Sender domain look-alike | SUSPICIOUS | sharepoint-docs-online.example imitates 'sharepoint' but is not an official sharepoint domain. |
| SPF | SUSPICIOUS | result = fail |
| DKIM | SUSPICIOUS | result = none |
| DMARC | SUSPICIOUS | result = fail |

## 3. Domains and links

| Domain | Seen in | Automatic notes | Domain age (WHOIS) | VirusTotal / urlscan |
|---|---|---|---|---|
| mailer.badhost.example | Return-Path | - |  |  |
| sharepoint-docs-online.example | From, link | imitates sharepoint |  |  |

Full links (do **not** click):

- `https://sharepoint-docs-online.example/view?id=88213`

## 4. Attachments

No attachments.

## 5. Content cues

- Pressure / credential words found: expires
- [ ] Was the user expecting this email?
- [ ] Does the request fit how this sender normally behaves?
- [ ] Does it ask for credentials, payment, gift cards or secrecy?

## 6. Blast radius (search the mail gateway and proxy)

- Other recipients: 
- Users who **opened** it: 
- Users who **clicked** a link: 
- Users who **entered credentials / opened the attachment**:

## Analyst conclusion

**Verdict: PHISHING (credential harvesting). Severity P2.**

Evidence, strongest first:
1. The sender domain `sharepoint-docs-online.example` imitates SharePoint but is not a Microsoft domain.
2. SPF = fail, DKIM = none, DMARC = fail, so the mail is not authorised by the domain it claims to come from.
3. The envelope sender (`mailer.badhost.example`) differs from the visible From domain.
4. The only call to action is a link to the same look-alike domain asking the user to sign in, with a hook ("Q1 Salary Revision") that creates curiosity and an expiry ("expires today") that creates pressure.

What this teaches: there is no attachment and no malware. The attack is only the link and the fake login page behind it.

Domain age, VirusTotal and urlscan lookups were **not performed**: the case is synthetic and `.example` domains are reserved (they can never be registered or looked up). In a real case, do these before closing.

**Actions (real case):** purge from all mailboxes, block the domain at the proxy and DNS, find who clicked (proxy logs for the domain) and who submitted credentials (POST requests), then reset those passwords, revoke sessions and check mailbox rules and sign-ins.
