# Phishing investigation: case3_ceo_gift_card_fraud/email.eml

_Filled in automatically from the email. Blank cells and the verdict need a human._

## 1. Header facts

| Field | Value |
|---|---|
| From | "Rahul Mehta (CEO)" <rahul.mehta.ceo@freemail.example> |
| Reply-To | - |
| Return-Path | <rahul.mehta.ceo@freemail.example> |
| To | priya.finance@corp.example |
| Subject | Quick favour, keep this confidential |
| Date | Fri, 13 Mar 2026 10:03:21 +0000 |
| Message-ID | <case3@freemail.example> |
| Public IPs in Received chain | 192.0.2.140 |

Received chain (oldest first):

1. from mail-out.freemail.example (unknown [192.0.2.140]) by mx.corp.example with ESMTP; Fri, 13 Mar 2026 10:03:21 +0000
2. from mx.corp.example ([10.0.0.5]) by mail.corp.example with ESMTP; Fri, 13 Mar 2026 10:03:21 +0000

## 2. Sender and authentication checks

| Check | Result | Observation |
|---|---|---|
| From vs Reply-To | OK | No Reply-To header. |
| From vs Return-Path | OK | Same domain (freemail.example). |
| Display name vs address | OK | Display name 'Rahul Mehta (CEO)'. |
| Executive name on a free mailbox | SUSPICIOUS | 'Rahul Mehta (CEO)' uses free-mail domain freemail.example. Real executives write from the company domain. |
| Sender domain look-alike | OK | No brand imitation detected. |
| SPF | OK | result = pass |
| DKIM | OK | result = pass |
| DMARC | OK | result = pass |

## 3. Domains and links

| Domain | Seen in | Automatic notes | Domain age (WHOIS) | VirusTotal / urlscan |
|---|---|---|---|---|
| freemail.example | From, Return-Path | - |  |  |

No links found.

## 4. Attachments

No attachments.

## 5. Content cues

- Pressure / credential words found: confidential, do not tell, gift card, urgent
- [ ] Was the user expecting this email?
- [ ] Does the request fit how this sender normally behaves?
- [ ] Does it ask for credentials, payment, gift cards or secrecy?

## 6. Blast radius (search the mail gateway and proxy)

- Other recipients: 
- Users who **opened** it: 
- Users who **clicked** a link: 
- Users who **entered credentials / opened the attachment**:

## Analyst conclusion

**Verdict: PHISHING (business email compromise / CEO fraud). Severity P2.**

Evidence, strongest first:
1. A message from "Rahul Mehta (CEO)" sent from a **free mailbox** (`freemail.example`). A real executive writes from the company domain.
2. The classic request: buy **gift cards** and send the codes, with **secrecy** ("do not tell anyone"), **urgency** and "I cannot talk" (so the victim cannot verify).
3. An unusual request for a finance employee. Always compare it with the normal payment process, which never involves gift cards.

What this teaches: **SPF, DKIM and DMARC all passed.** They only prove the mail really came from `freemail.example`, which the attacker legitimately owns. A passing authentication result does not mean the email is trustworthy, and there are no links or attachments to scan. This attack is caught by reading the context.

**Actions (real case):** do not reply or buy anything, confirm with the real CEO by phone or chat, check whether the recipient already bought cards (if so, contact the gift-card provider quickly), block the sender, and warn the finance team.
