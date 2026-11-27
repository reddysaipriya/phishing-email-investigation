#!/usr/bin/env python3
"""Generate the four SYNTHETIC case emails. Nothing here is real or harmful.

Domains use the reserved ".example" TLD (or example.com); IPs are from the
documentation ranges (RFC 5737). "Attachments" are text placeholders that only
look risky by name.
"""
import os
from email.message import EmailMessage
from email.policy import SMTP

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "..", "cases")

RECEIVED_TAIL = "from mx.corp.example ([10.0.0.5]) by mail.corp.example with ESMTP; Fri, 13 Mar 2026 %s +0000"


def base(msg, mailfrom, ip, helo, t, auth, frm, to, subject, msgid, reply_to=None):
    msg["Return-Path"] = "<%s>" % mailfrom
    msg["Received"] = RECEIVED_TAIL % t
    msg["Received"] = "from %s (unknown [%s]) by mx.corp.example with ESMTP; Fri, 13 Mar 2026 %s +0000" % (helo, ip, t)
    msg["Authentication-Results"] = "mx.corp.example; " + auth
    msg["From"] = frm
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = "Fri, 13 Mar 2026 %s +0000" % t
    msg["Message-ID"] = msgid


def save(msg, case, name="email.eml"):
    d = os.path.join(CASES, case)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as fh:
        fh.write(msg.as_bytes(policy=SMTP))


def case1():
    m = EmailMessage()
    base(m, "bounce@mailer.badhost.example", "203.0.113.88", "mailer.badhost.example", "08:41:10",
         "spf=fail smtp.mailfrom=badhost.example; dkim=none; dmarc=fail header.from=sharepoint-docs-online.example",
         "SharePoint Online <noreply@sharepoint-docs-online.example>", "employee@corp.example",
         "Priya shared \"Q1 Salary Revision\" with you", "<case1@sharepoint-docs-online.example>")
    m.set_content("Priya Nair shared a file with you. Open it here: https://sharepoint-docs-online.example/view?id=88213")
    m.add_alternative('<html><body><p>Priya Nair shared a file with you: <b>Q1 Salary Revision.xlsx</b></p>'
                      '<p><a href="https://sharepoint-docs-online.example/view?id=88213">Open in SharePoint</a></p>'
                      '<p>You must sign in with your work account to view the file. This link expires today.</p></body></html>', subtype="html")
    save(m, "case1_fake_sharepoint_share")


def case2():
    m = EmailMessage()
    base(m, "accounts@global-vendor-pay.example", "198.51.100.61", "smtp.global-vendor-pay.example", "09:12:44",
         "spf=softfail; dkim=none; dmarc=none",
         '"Accounts Receivable" <accounts@global-vendor-pay.example>', "finance@corp.example",
         "Overdue invoice 8812: final notice", "<case2@global-vendor-pay.example>")
    m.set_content("Final notice: invoice 8812 is overdue. Open the attached invoice immediately to avoid a late payment charge.")
    m.add_attachment(b"PLACEHOLDER TEXT - NOT A REAL SCRIPT", maintype="application", subtype="octet-stream", filename="Invoice_8812.pdf.js")
    m.add_attachment(b"PLACEHOLDER TEXT - NOT A REAL ARCHIVE", maintype="application", subtype="zip", filename="Statement.zip")
    save(m, "case2_invoice_with_script")


def case3():
    m = EmailMessage()
    base(m, "rahul.mehta.ceo@freemail.example", "192.0.2.140", "mail-out.freemail.example", "10:03:21",
         "spf=pass smtp.mailfrom=freemail.example; dkim=pass header.d=freemail.example; dmarc=pass header.from=freemail.example",
         '"Rahul Mehta (CEO)" <rahul.mehta.ceo@freemail.example>', "priya.finance@corp.example",
         "Quick favour, keep this confidential", "<case3@freemail.example>")
    m.set_content("Hi Priya, I am in a meeting and cannot talk. I need you to buy 5 gift cards of 10,000 each for a client "
                  "today. Send me the codes here. It is urgent and confidential, do not tell anyone. I will reimburse you.")
    save(m, "case3_ceo_gift_card_fraud")


def case4():
    m = EmailMessage()
    base(m, "benefits@benefits.example.com", "192.0.2.25", "mail.benefits.example.com", "07:30:05",
         "spf=pass smtp.mailfrom=benefits.example.com; dkim=pass header.d=benefits.example.com; dmarc=pass header.from=benefits.example.com",
         '"Corp Benefits" <benefits@benefits.example.com>', "employee@corp.example",
         "Action required: open enrollment closes Friday", "<case4@benefits.example.com>")
    m.set_content("Reminder: open enrollment closes this Friday. Please confirm your choices in the benefits portal: "
                  "https://benefits.example.com/enroll")
    m.add_alternative('<html><body><p>Reminder: open enrollment closes this <b>Friday</b>. Please confirm your choices.</p>'
                      '<p><a href="https://benefits.example.com/enroll">https://benefits.example.com/enroll</a></p></body></html>', subtype="html")
    save(m, "case4_benefits_reminder_legitimate")


if __name__ == "__main__":
    case1(); case2(); case3(); case4()
    print("Case emails written to", os.path.abspath(CASES))
