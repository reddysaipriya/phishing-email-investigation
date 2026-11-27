# Phishing Email Investigation

A small workbook for practising **how to investigate a reported phishing email**: check the sender, read the headers, examine domains and attachments, and organise the observations into a **triage checklist** with a clear verdict.

It contains:

- `investigate.py`: turns any `.eml` file into a **pre-filled checklist** (what a computer can read is filled in; what needs a human is left blank).
- **4 worked cases** (three malicious, one legitimate) with the email, the checklist and a written conclusion.
- A blank **checklist template** and a **header-reading cheat sheet**.

> **Learning project.** All emails are **synthetic**. Domains use the reserved `.example` TLD (so they can never resolve to a real site), IPs come from documentation ranges, and "attachments" are text placeholders. Python 3.9+, no dependencies, no network calls. Attachments are hashed, never opened.

## How an investigation flows

1. **Preserve** the original `.eml` (not a screenshot) and do not click anything.
2. **Headers:** `Authentication-Results`, then `From` vs `Reply-To` vs `Return-Path`, then the `Received` chain (bottom up).
3. **Sender:** display name, look-alike domain, executive name on a free mailbox.
4. **Links and domains:** where do they really go? How old is the domain? What does VirusTotal or urlscan say?
5. **Attachments:** file type, double extensions, hash.
6. **Blast radius:** who else received it, who clicked, who entered credentials?
7. **Verdict, severity and actions**, with your reasoning written down.

## Quick start

```bash
git clone https://github.com/reddysaipriya/phishing-email-investigation.git
cd phishing-email-investigation

# create a pre-filled checklist for any email
python3 investigate.py cases/case3_ceo_gift_card_fraud/email.eml -o my_case.md
```

Open `my_case.md`, complete the blanks (WHOIS, VirusTotal, blast radius, verdict) and keep it with the ticket. A blank version is in [`templates/investigation_checklist.md`](templates/investigation_checklist.md).

## Example: what the tool fills in

For `case3_ceo_gift_card_fraud`:

```text
| Check                            | Result     | Observation |
| From vs Reply-To                 | OK         | No Reply-To header. |
| Executive name on a free mailbox | SUSPICIOUS | 'Rahul Mehta (CEO)' uses free-mail domain freemail.example. ... |
| SPF                              | OK         | result = pass |
| DKIM                             | OK         | result = pass |
| DMARC                            | OK         | result = pass |
```

Authentication passes here, yet the email is fraud. That is the point of the case.

## The four cases

| Case | What it shows | Verdict |
|---|---|---|
| [`case1_fake_sharepoint_share`](cases/case1_fake_sharepoint_share/investigation.md) | Look-alike domain, failed SPF/DMARC, a link to a fake sign-in with no attachment | Phishing (credential harvesting), P2 |
| [`case2_invoice_with_script`](cases/case2_invoice_with_script/investigation.md) | `Invoice.pdf.js` double extension, ZIP, pressure wording, **no look-alike domain and no links** | Phishing / malware delivery, P2 |
| [`case3_ceo_gift_card_fraud`](cases/case3_ceo_gift_card_fraud/investigation.md) | CEO name on a free mailbox, gift cards and secrecy. **SPF, DKIM and DMARC all pass** | Business email compromise, P2 |
| [`case4_benefits_reminder_legitimate`](cases/case4_benefits_reminder_legitimate/investigation.md) | Urgent wording and a link, but authentication passes and the link matches the sender | **Legitimate (false positive)**, P4 |

Each case folder has `email.eml` (the message) and `investigation.md` (the checklist plus the analyst conclusion). Try to reach your own verdict from `email.eml` before reading the conclusion.

## What the cases teach

- Authentication **pass does not mean safe** (case 3), and a **fail alone is not proof** of an attack.
- Missing links or look-alike domains does not mean a message is clean (case 2).
- Urgency words alone are not a verdict (case 4): weigh authentication, link destination and context together.
- Closing a **false positive correctly** matters as much as catching a real phish.

## Project layout

```text
investigate.py                         .eml -> pre-filled checklist (Markdown)
cases/<case>/email.eml                 the synthetic email
cases/<case>/investigation.md          checklist + analyst conclusion
templates/investigation_checklist.md   blank checklist
docs/reading-email-headers.md          header cheat sheet
tools/generate_samples.py              builds the four emails
tools/build_cases.py                   rebuilds the investigation.md files
tests/test_investigate.py              16 unit tests
```

Rebuild the cases with `python3 tools/generate_samples.py && python3 tools/build_cases.py`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Limitations (honest list)

- The checklist covers what is readable offline. **WHOIS, VirusTotal, urlscan and mail-gateway searches are manual** steps, and the case write-ups say they were not performed because the domains are synthetic.
- The brand look-alike and free-mail checks use short built-in lists.
- Four cases are a small sample. Real phishing is more varied and often cleverer.
- This is a checklist helper, not a detection engine. The verdict is yours.

## Ideas for next steps

- Add more cases (QR-code phishing, reply-chain hijack, OAuth consent phishing).
- Optional lookups for domain age and reputation behind a flag.
- Export the checklist straight into a ticket format.

## License

MIT, see [LICENSE](LICENSE).
