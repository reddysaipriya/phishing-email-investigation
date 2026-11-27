# Phishing investigation: case4_benefits_reminder_legitimate/email.eml

_Filled in automatically from the email. Blank cells and the verdict need a human._

## 1. Header facts

| Field | Value |
|---|---|
| From | Corp Benefits <benefits@benefits.example.com> |
| Reply-To | - |
| Return-Path | <benefits@benefits.example.com> |
| To | employee@corp.example |
| Subject | Action required: open enrollment closes Friday |
| Date | Fri, 13 Mar 2026 07:30:05 +0000 |
| Message-ID | <case4@benefits.example.com> |
| Public IPs in Received chain | 192.0.2.25 |

Received chain (oldest first):

1. from mail.benefits.example.com (unknown [192.0.2.25]) by mx.corp.example with ESMTP; Fri, 13 Mar 2026 07:30:05 +0000
2. from mx.corp.example ([10.0.0.5]) by mail.corp.example with ESMTP; Fri, 13 Mar 2026 07:30:05 +0000

## 2. Sender and authentication checks

| Check | Result | Observation |
|---|---|---|
| From vs Reply-To | OK | No Reply-To header. |
| From vs Return-Path | OK | Same domain (benefits.example.com). |
| Display name vs address | OK | Display name 'Corp Benefits'. |
| Executive name on a free mailbox | OK | Not detected. |
| Sender domain look-alike | OK | No brand imitation detected. |
| SPF | OK | result = pass |
| DKIM | OK | result = pass |
| DMARC | OK | result = pass |

## 3. Domains and links

| Domain | Seen in | Automatic notes | Domain age (WHOIS) | VirusTotal / urlscan |
|---|---|---|---|---|
| benefits.example.com | From, Return-Path, link | - |  |  |

Full links (do **not** click):

- `https://benefits.example.com/enroll`

## 4. Attachments

No attachments.

## 5. Content cues

- Pressure / credential words found: confirm
- [ ] Was the user expecting this email?
- [ ] Does the request fit how this sender normally behaves?
- [ ] Does it ask for credentials, payment, gift cards or secrecy?

## 6. Blast radius (search the mail gateway and proxy)

- Other recipients: 
- Users who **opened** it: 
- Users who **clicked** a link: 
- Users who **entered credentials / opened the attachment**:

## Analyst conclusion

**Verdict: LEGITIMATE (false positive). Severity P4.**

Why it looks suspicious: the subject says "Action required" and mentions a deadline, and the email contains a link.

Why it is legitimate:
1. SPF, DKIM and DMARC all **pass** and align with the visible From domain.
2. The link goes to `benefits.example.com`, the **same domain as the sender**, and the visible link text matches the real destination.
3. No attachments, no look-alike domain, no request for credentials or payment, and no secrecy. The deadline matches a normal annual process.

What this teaches: urgency words alone are not a verdict. Always weigh authentication, link destination and context together. Closing a false positive correctly is as important as catching a real phish.

**Actions (real case):** reply to the reporting user that it is genuine, but remind them they can always open the portal by typing its address themselves instead of clicking an email link. Suggest tuning any rule that alerts on deadline wording alone.
