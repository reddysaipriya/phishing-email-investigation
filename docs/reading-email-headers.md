# Reading email headers (cheat sheet)

Headers are the email's "postmark and passport". The body can say anything, but some headers are written by servers the attacker does not control.

## The fields that matter

| Header | What it is | What to check |
|---|---|---|
| `From` | The address and name the **reader sees** | Easy to fake. Compare the display name with the real address. |
| `Reply-To` | Where replies go | A different domain from `From` is a classic phishing sign. |
| `Return-Path` | Where bounces go (the envelope sender) | Should match `From` for normal mail. |
| `Received` | One line per server that handled the mail | **Read from the bottom up**: the bottom line is the first server. Note the public IPs. |
| `Authentication-Results` | SPF / DKIM / DMARC outcome written by **your** mail server | Trust this one more than anything the sender wrote. |
| `Message-ID` | A unique ID | The domain part should look like the sender's. |
| `X-Originating-IP` | Client IP (not always present) | Reputation and country. |

## SPF, DKIM, DMARC in one minute

| Check | Question it answers | Typical bad values |
|---|---|---|
| **SPF** | Is the sending server allowed to send for this domain? | `fail`, `softfail`, `none` |
| **DKIM** | Was the message signed by the domain and not changed? | `fail`, `none` |
| **DMARC** | Do SPF/DKIM **align** with the visible `From` domain, and what should happen if not? | `fail`, `none` |

**A pass does not mean safe.** If an attacker owns a domain (or uses a free mailbox), they can pass all three. See `cases/case3_ceo_gift_card_fraud`. And a **fail does not always mean malicious**: misconfigured legitimate senders fail too, so combine with other evidence.

## A quick reading order

1. `Authentication-Results`: what did your server conclude?
2. `From` vs `Reply-To` vs `Return-Path`: do the domains agree?
3. `Received` (bottom up): where did it really come from?
4. Then links, attachments and wording.
