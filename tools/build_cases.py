#!/usr/bin/env python3
"""Rebuild cases/<case>/investigation.md.

Each file = the checklist that investigate.py fills in automatically
+ a written analyst conclusion (below), so the worked examples are reproducible.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
import investigate  # noqa: E402

NOT_CHECKED = ("Domain age, VirusTotal and urlscan lookups were **not performed**: the case is synthetic and `.example` domains "
               "are reserved (they can never be registered or looked up). In a real case, do these before closing.")

CONCLUSIONS = {
    "case1_fake_sharepoint_share": """\
## Analyst conclusion

**Verdict: PHISHING (credential harvesting). Severity P2.**

Evidence, strongest first:
1. The sender domain `sharepoint-docs-online.example` imitates SharePoint but is not a Microsoft domain.
2. SPF = fail, DKIM = none, DMARC = fail, so the mail is not authorised by the domain it claims to come from.
3. The envelope sender (`mailer.badhost.example`) differs from the visible From domain.
4. The only call to action is a link to the same look-alike domain asking the user to sign in, with a hook ("Q1 Salary Revision") that creates curiosity and an expiry ("expires today") that creates pressure.

What this teaches: there is no attachment and no malware. The attack is only the link and the fake login page behind it.

""" + NOT_CHECKED + """

**Actions (real case):** purge from all mailboxes, block the domain at the proxy and DNS, find who clicked (proxy logs for the domain) and who submitted credentials (POST requests), then reset those passwords, revoke sessions and check mailbox rules and sign-ins.
""",
    "case2_invoice_with_script": """\
## Analyst conclusion

**Verdict: PHISHING / MALWARE DELIVERY. Severity P2.**

Evidence, strongest first:
1. `Invoice_8812.pdf.js` is a **script disguised as a PDF** with a double extension.
2. A second attachment is a ZIP (archives can hide contents from scanners).
3. SPF = softfail, DKIM = none, DMARC = none: no authentication backs the sender.
4. Pressure language: "final notice", "overdue", "immediately", sent to the finance mailbox.

What this teaches: the sender domain is **not** a brand look-alike, and the email has no links. A tool that only checks for look-alike domains would miss it. Attachment checks and authentication results catch it.

The attachments in this case are text placeholders. In a real case, never open the file on a normal machine: hash it, search the hash, and detonate it in a sandbox.

""" + NOT_CHECKED + """

**Actions (real case):** purge, block the sender domain, search endpoint logs for the file name or hash, and isolate any host where it was opened.
""",
    "case3_ceo_gift_card_fraud": """\
## Analyst conclusion

**Verdict: PHISHING (business email compromise / CEO fraud). Severity P2.**

Evidence, strongest first:
1. A message from "Rahul Mehta (CEO)" sent from a **free mailbox** (`freemail.example`). A real executive writes from the company domain.
2. The classic request: buy **gift cards** and send the codes, with **secrecy** ("do not tell anyone"), **urgency** and "I cannot talk" (so the victim cannot verify).
3. An unusual request for a finance employee. Always compare it with the normal payment process, which never involves gift cards.

What this teaches: **SPF, DKIM and DMARC all passed.** They only prove the mail really came from `freemail.example`, which the attacker legitimately owns. A passing authentication result does not mean the email is trustworthy, and there are no links or attachments to scan. This attack is caught by reading the context.

**Actions (real case):** do not reply or buy anything, confirm with the real CEO by phone or chat, check whether the recipient already bought cards (if so, contact the gift-card provider quickly), block the sender, and warn the finance team.
""",
    "case4_benefits_reminder_legitimate": """\
## Analyst conclusion

**Verdict: LEGITIMATE (false positive). Severity P4.**

Why it looks suspicious: the subject says "Action required" and mentions a deadline, and the email contains a link.

Why it is legitimate:
1. SPF, DKIM and DMARC all **pass** and align with the visible From domain.
2. The link goes to `benefits.example.com`, the **same domain as the sender**, and the visible link text matches the real destination.
3. No attachments, no look-alike domain, no request for credentials or payment, and no secrecy. The deadline matches a normal annual process.

What this teaches: urgency words alone are not a verdict. Always weigh authentication, link destination and context together. Closing a false positive correctly is as important as catching a real phish.

**Actions (real case):** reply to the reporting user that it is genuine, but remind them they can always open the portal by typing its address themselves instead of clicking an email link. Suggest tuning any rule that alerts on deadline wording alone.
""",
}


def main():
    cases_dir = os.path.join(ROOT, "cases")
    for case, conclusion in CONCLUSIONS.items():
        eml = os.path.join(cases_dir, case, "email.eml")
        if not os.path.exists(eml):
            raise SystemExit("Missing %s. Run tools/generate_samples.py first." % eml)
        checklist = investigate.render(investigate.extract(investigate.load(eml)), case + "/email.eml")
        # replace the blank verdict/actions sections with the written conclusion
        head = checklist.split("## 7. Verdict")[0].rstrip() + "\n\n"
        with open(os.path.join(cases_dir, case, "investigation.md"), "w", encoding="utf-8") as fh:
            fh.write(head + conclusion)
        print("wrote", case)


if __name__ == "__main__":
    main()
