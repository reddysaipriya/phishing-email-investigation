import contextlib
import email
import io
import os
import sys
import unittest
from email import policy
from email.message import EmailMessage

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import investigate as inv  # noqa: E402

CASES = os.path.join(os.path.dirname(__file__), "..", "cases")


def msg(frm="A <a@good.example.com>", headers=None, plain="Hello", html=None, atts=()):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, "me@corp.example", "Test"
    for k, v in (headers or {}).items():
        m[k] = v
    m.set_content(plain)
    if html:
        m.add_alternative(html, subtype="html")
    for n, d in atts:
        m.add_attachment(d, maintype="application", subtype="octet-stream", filename=n)
    return email.message_from_bytes(m.as_bytes(), policy=policy.default)


def statuses(m):
    return {c["check"]: c["status"] for c in inv.sender_checks(inv.extract(m))}


def case(name):
    return inv.extract(inv.load(os.path.join(CASES, name, "email.eml")))


class HelperTests(unittest.TestCase):
    def test_domain_helpers(self):
        self.assertEqual(inv.domain_of('"X" <U@Mail.Example.com>'), "mail.example.com")
        self.assertEqual(inv.base_domain("login.news.example.com"), "example.com")

    def test_lookalike(self):
        self.assertEqual(inv.lookalike("sharepoint-docs-online.example"), "sharepoint")
        self.assertEqual(inv.lookalike("micr0soft-verify.example"), "microsoft")
        self.assertIsNone(inv.lookalike("company.sharepoint.com"))
        self.assertIsNone(inv.lookalike("benefits.example.com"))


class SenderCheckTests(unittest.TestCase):
    def test_reply_to_and_return_path_mismatch(self):
        s = statuses(msg(headers={"Reply-To": "x@evil.example", "Return-Path": "<y@other.example>"}))
        self.assertEqual(s["From vs Reply-To"], "SUSPICIOUS")
        self.assertEqual(s["From vs Return-Path"], "SUSPICIOUS")

    def test_exec_on_freemail(self):
        s = statuses(msg(frm='"Asha Rao (CFO)" <asha@freemail.example>'))
        self.assertEqual(s["Executive name on a free mailbox"], "SUSPICIOUS")
        self.assertEqual(statuses(msg(frm='"Asha Rao (CFO)" <asha@corp.example>'))["Executive name on a free mailbox"], "OK")

    def test_auth_results(self):
        s = statuses(msg(headers={"Authentication-Results": "mx; spf=pass; dkim=pass; dmarc=pass"}))
        self.assertEqual((s["SPF"], s["DKIM"], s["DMARC"]), ("OK", "OK", "OK"))
        s = statuses(msg(headers={"Authentication-Results": "mx; spf=fail; dkim=none; dmarc=fail"}))
        self.assertEqual((s["SPF"], s["DKIM"], s["DMARC"]), ("SUSPICIOUS",) * 3)

    def test_missing_auth_header_needs_manual_check(self):
        self.assertEqual(statuses(msg())["SPF / DKIM / DMARC"], "CHECK")


class AttachmentAndLinkTests(unittest.TestCase):
    def test_attachment_notes(self):
        self.assertEqual(inv.attachment_notes({"name": "Invoice.pdf.js"}), ["double extension"])
        self.assertIn("macro-enabled Office file", inv.attachment_notes({"name": "a.xlsm"}))
        self.assertEqual(inv.attachment_notes({"name": "report.pdf"}), [])

    def test_hash_recorded(self):
        x = inv.extract(msg(atts=[("a.bin", b"abc")]))
        self.assertEqual(x["atts"][0]["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_anchor_text_is_not_an_ioc(self):
        x = inv.extract(msg(html='<a href="http://evil.example/x">https://login.microsoftonline.com/verify</a>'))
        self.assertEqual(x["urls"], ["http://evil.example/x"])
        notes = {r["domain"]: r["notes"] for r in inv.domain_rows(x)}
        self.assertTrue(any("claims login.microsoftonline.com" in n for n in notes["evil.example"]))


class CaseTests(unittest.TestCase):
    def test_case1_phishing_signals(self):
        s = inv.summary(case("case1_fake_sharepoint_share"))
        for c in ("Sender domain look-alike", "SPF", "DMARC", "From vs Return-Path"):
            self.assertIn(c, s["suspicious_checks"])

    def test_case2_attachment_signals(self):
        s = inv.summary(case("case2_invoice_with_script"))
        notes = [n for a in s["attachments"] for n in a["notes"]]
        self.assertIn("double extension", notes)
        self.assertIn("archive (may hide contents)", notes)

    def test_case3_passes_authentication_but_is_flagged_on_context(self):
        s = inv.summary(case("case3_ceo_gift_card_fraud"))
        self.assertEqual(s["suspicious_checks"], ["Executive name on a free mailbox"])
        self.assertTrue({"gift card", "confidential"} <= set(case("case3_ceo_gift_card_fraud")["keywords"]))

    def test_case4_legitimate_has_no_suspicious_checks_despite_urgent_words(self):
        x = case("case4_benefits_reminder_legitimate")
        self.assertEqual(inv.summary(x)["suspicious_checks"], [])
        self.assertTrue(x["keywords"])        # urgency words are present, yet the email is fine

    def test_every_case_has_a_written_investigation(self):
        for name in os.listdir(CASES):
            with open(os.path.join(CASES, name, "investigation.md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## Analyst conclusion", text, name)
            self.assertIn("**Verdict:", text, name)


class RenderTests(unittest.TestCase):
    def test_sections_present(self):
        text = inv.render(case("case2_invoice_with_script"), "x.eml")
        for h in ("## 1. Header facts", "## 2. Sender and authentication checks", "## 3. Domains and links",
                  "## 4. Attachments", "## 7. Verdict"):
            self.assertIn(h, text)

    def test_cli_prints(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            inv.main([os.path.join(CASES, "case3_ceo_gift_card_fraud", "email.eml")])
        self.assertIn("Phishing investigation", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
