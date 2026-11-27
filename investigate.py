#!/usr/bin/env python3
"""Phishing Email Investigation helper

Turns an .eml file into a pre-filled investigation checklist (Markdown).
What a computer can read is filled in for you (header facts, authentication
results, sender and domain observations, attachment hashes). What needs a human
(WHOIS age, VirusTotal, "did the user click?", the verdict) is left as blanks
for you to complete.

Offline: no network calls, and attachments are hashed, never opened.
"""
import argparse
import email
import hashlib
import ipaddress
import os
import re
import sys
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import urlparse

__version__ = "1.0.0"

FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "protonmail.com", "icloud.com", "freemail.example"}
EXEC_TITLES = re.compile(r"\b(ceo|cfo|coo|cto|director|president|chairman|md|managing director|finance head|hr head)\b", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
BAD_TLDS = {"top", "xyz", "click", "icu", "buzz", "cyou", "rest", "gq", "tk", "ml", "cf", "ga", "work", "zip", "mov"}
RISKY_EXT = {"exe", "scr", "js", "jse", "vbs", "bat", "cmd", "com", "ps1", "lnk", "iso", "img", "jar", "msi", "hta", "wsf"}
MACRO_EXT = {"docm", "xlsm", "pptm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz"}
HTML_EXT = {"html", "htm", "svg"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(exe|scr|js|vbs|bat|cmd|lnk|iso|hta|html?)$", re.I)
BRANDS = {
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "office365.com", "sharepoint.com"},
    "sharepoint": {"sharepoint.com", "microsoft.com"}, "onedrive": {"onedrive.com", "live.com", "microsoft.com"},
    "docusign": {"docusign.com", "docusign.net"}, "dropbox": {"dropbox.com"}, "paypal": {"paypal.com"},
    "google": {"google.com", "gmail.com"}, "amazon": {"amazon.com", "amazon.in"}, "apple": {"apple.com", "icloud.com"},
    "linkedin": {"linkedin.com"}, "dhl": {"dhl.com"}, "hdfc": {"hdfcbank.com"}, "icici": {"icicibank.com"},
}
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s", "@": "a"})
KEYWORDS = ["urgent", "immediately", "verify", "suspend", "password", "confirm", "unusual", "act now", "gift card", "wire",
            "invoice", "payment", "final notice", "do not tell", "confidential", "click here", "expires", "deadline", "overdue"]
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def domain_of(value: Optional[str]) -> str:
    addr = parseaddr(value or "")[1]
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else ""


def base_domain(host: str) -> str:
    p = host.lower().strip(".").split(".")
    return ".".join(p[-2:]) if len(p) >= 2 else host.lower()


def is_internal(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"))


def lookalike(host: str) -> Optional[str]:
    reg = base_domain(host)
    low = host.lower()
    norm = low.translate(LEET)
    for brand, official in BRANDS.items():
        if reg in official:
            continue
        if brand in low or brand in norm:
            return brand
    return None


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.items = []
        self._h = None
        self._t: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._h = dict(attrs).get("href") or ""
            self._t = []

    def handle_data(self, data):
        if self._h is not None:
            self._t.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._h is not None:
            self.items.append((self._h, "".join(self._t).strip()))
            self._h = None


# --------------------------------------------------------------------------
# extraction
# --------------------------------------------------------------------------

def extract(msg) -> Dict:
    """Pull every machine-readable fact out of the message."""
    hdr = {k: str(msg.get(k) or "") for k in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID")}
    auth = {"spf": "", "dkim": "", "dmarc": ""}
    for h in msg.get_all("Authentication-Results") or []:
        for k in auth:
            m = re.search(r"\b%s=(\w+)" % k, str(h).lower())
            if m and not auth[k]:
                auth[k] = m.group(1)

    hops = [re.sub(r"\s+", " ", str(h)) for h in (msg.get_all("Received") or [])][::-1]
    ips = []
    for h in hops:
        for ip in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", h):
            if not is_internal(ip) and ip not in ips:
                ips.append(ip)

    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if isinstance(content, str):
            (plain if part.get_content_type() == "text/plain" else html if part.get_content_type() == "text/html" else []).append(content)
    plain_t, html_t = "\n".join(plain), "\n".join(html)

    an = _Anchors()
    try:
        an.feed(html_t)
    except Exception:
        pass
    no_anchor_text = re.sub(r"<a\b[^>]*>.*?</a>", " ", html_t, flags=re.S | re.I)
    urls = []
    for u in URL_RE.findall(plain_t) + URL_RE.findall(no_anchor_text) + [h for h, _ in an.items if h.lower().startswith("http")]:
        u = u.rstrip(".,;")
        if u not in urls:
            urls.append(u)

    atts = []
    for part in msg.iter_attachments():
        name = part.get_filename() or "(no name)"
        data = part.get_payload(decode=True) or b""
        atts.append({"name": name, "type": part.get_content_type(), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    text = (hdr["Subject"] + " " + plain_t + " " + re.sub(r"<[^>]+>", " ", html_t)).lower()
    return {"hdr": hdr, "auth": auth, "hops": hops, "ips": ips, "urls": urls, "anchors": an.items,
            "atts": atts, "keywords": sorted({k for k in KEYWORDS if k in text}),
            "has_auth_header": bool(msg.get_all("Authentication-Results"))}


# --------------------------------------------------------------------------
# observations (each returns (status, note); status = OK / SUSPICIOUS / CHECK)
# --------------------------------------------------------------------------

def sender_checks(x: Dict) -> List[Dict]:
    h = x["hdr"]
    f, r, rp = domain_of(h["From"]), domain_of(h["Reply-To"]), domain_of(h["Return-Path"])
    out = []

    def add(name, status, note):
        out.append({"check": name, "status": status, "note": note})

    if not r:
        add("From vs Reply-To", "OK", "No Reply-To header.")
    elif base_domain(r) == base_domain(f):
        add("From vs Reply-To", "OK", "Same domain (%s)." % f)
    else:
        add("From vs Reply-To", "SUSPICIOUS", "Replies would go to %s, not %s." % (r, f))
    if not rp:
        add("From vs Return-Path", "CHECK", "No Return-Path header.")
    elif base_domain(rp) == base_domain(f):
        add("From vs Return-Path", "OK", "Same domain (%s)." % f)
    else:
        add("From vs Return-Path", "SUSPICIOUS", "Bounce address domain %s differs from %s." % (rp, f))
    disp, addr = parseaddr(h["From"])
    shown = re.search(r"[\w.+-]+@([\w.-]+)", disp or "")
    if shown and base_domain(shown.group(1)) != base_domain(domain_of(addr)):
        add("Display name vs address", "SUSPICIOUS", "Display name shows %s but the real address is %s." % (shown.group(0), addr))
    else:
        add("Display name vs address", "OK", "Display name '%s'." % (disp or "(none)"))
    if f in FREEMAIL and EXEC_TITLES.search(disp or ""):
        add("Executive name on a free mailbox", "SUSPICIOUS", "'%s' uses free-mail domain %s. Real executives write from the company domain." % (disp, f))
    else:
        add("Executive name on a free mailbox", "OK", "Not detected.")
    b = lookalike(f) if f else None
    if b:
        add("Sender domain look-alike", "SUSPICIOUS", "%s imitates '%s' but is not an official %s domain." % (f, b, b))
    else:
        add("Sender domain look-alike", "OK", "No brand imitation detected.")
    if x["has_auth_header"]:
        for k in ("spf", "dkim", "dmarc"):
            v = x["auth"][k]
            add(k.upper(), "OK" if v == "pass" else "SUSPICIOUS", "result = %s" % (v or "not present"))
    else:
        add("SPF / DKIM / DMARC", "CHECK", "No Authentication-Results header; verify in the mail gateway.")
    return out


def domain_rows(x: Dict) -> List[Dict]:
    rows: Dict[str, Dict] = {}

    def add(dom, where):
        if dom:
            rows.setdefault(dom, {"domain": dom, "where": set(), "notes": []})["where"].add(where)

    h = x["hdr"]
    add(domain_of(h["From"]), "From")
    add(domain_of(h["Reply-To"]), "Reply-To")
    add(domain_of(h["Return-Path"]), "Return-Path")
    for u in x["urls"]:
        add((urlparse(u).hostname or "").lower(), "link")
    for dom, r in rows.items():
        if IPV4.match(dom):
            r["notes"].append("raw IP address")
            continue
        if "xn--" in dom:
            r["notes"].append("punycode")
        if dom in SHORTENERS:
            r["notes"].append("URL shortener")
        if dom.rsplit(".", 1)[-1] in BAD_TLDS:
            r["notes"].append("TLD often abused")
        b = lookalike(dom)
        if b:
            r["notes"].append("imitates " + b)
    # visible link text that points elsewhere
    for href, text in x["anchors"]:
        tm = re.search(r"((?:https?://)?[a-z0-9.-]+\.[a-z]{2,})", text.lower())
        real = (urlparse(href).hostname or "").lower()
        if tm and real:
            shown = urlparse(tm.group(1) if "://" in tm.group(1) else "http://" + tm.group(1)).hostname or ""
            if shown and base_domain(shown) != base_domain(real) and real in rows:
                rows[real]["notes"].append("link text claims %s" % shown)
    return sorted(rows.values(), key=lambda r: r["domain"])


def attachment_notes(a: Dict) -> List[str]:
    name = a["name"]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    n = []
    if DOUBLE_EXT.search(name):
        n.append("double extension")
    elif ext in RISKY_EXT:
        n.append("executable/script type")
    if ext in MACRO_EXT:
        n.append("macro-enabled Office file")
    if ext in ARCHIVE_EXT:
        n.append("archive (may hide contents)")
    if ext in HTML_EXT:
        n.append("HTML file (fake login form / smuggling)")
    return n


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

ICON = {"OK": "OK", "SUSPICIOUS": "SUSPICIOUS", "CHECK": "CHECK MANUALLY"}


def esc(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def render(x: Dict, name: str) -> str:
    h = x["hdr"]
    L = ["# Phishing investigation: %s" % name, "",
         "_Filled in automatically from the email. Blank cells and the verdict need a human._", "",
         "## 1. Header facts", "", "| Field | Value |", "|---|---|"]
    for k in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID"):
        L.append("| %s | %s |" % (k, esc(h[k]) or "-"))
    L.append("| Public IPs in Received chain | %s |" % (", ".join(x["ips"]) or "none found"))
    L += ["", "Received chain (oldest first):", ""] + ["%d. %s" % (i, esc(r)) for i, r in enumerate(x["hops"], 1)]
    L += ["", "## 2. Sender and authentication checks", "", "| Check | Result | Observation |", "|---|---|---|"]
    checks = sender_checks(x)
    for c in checks:
        L.append("| %s | %s | %s |" % (c["check"], ICON[c["status"]], esc(c["note"])))
    L += ["", "## 3. Domains and links", "",
          "| Domain | Seen in | Automatic notes | Domain age (WHOIS) | VirusTotal / urlscan |", "|---|---|---|---|---|"]
    for r in domain_rows(x):
        L.append("| %s | %s | %s |  |  |" % (r["domain"], ", ".join(sorted(r["where"])), "; ".join(r["notes"]) or "-"))
    L += ["", "Full links (do **not** click):", ""] + ["- `%s`" % u for u in x["urls"]] if x["urls"] else ["", "No links found."]
    L += ["", "## 4. Attachments", ""]
    if x["atts"]:
        L += ["| File | Type | Size | SHA-256 | Notes | VirusTotal (by hash) |", "|---|---|---|---|---|---|"]
        for a in x["atts"]:
            L.append("| %s | %s | %d | `%s` | %s |  |" % (esc(a["name"]), a["type"], a["size"], a["sha256"], "; ".join(attachment_notes(a)) or "-"))
    else:
        L.append("No attachments.")
    L += ["", "## 5. Content cues", "",
          "- Pressure / credential words found: %s" % (", ".join(x["keywords"]) or "none"),
          "- [ ] Was the user expecting this email?", "- [ ] Does the request fit how this sender normally behaves?",
          "- [ ] Does it ask for credentials, payment, gift cards or secrecy?", "",
          "## 6. Blast radius (search the mail gateway and proxy)", "",
          "- Other recipients: ", "- Users who **opened** it: ", "- Users who **clicked** a link: ", "- Users who **entered credentials / opened the attachment**: ", "",
          "## 7. Verdict", "",
          "- [ ] Phishing   - [ ] Spam   - [ ] Legitimate (false positive)   - [ ] Needs escalation",
          "- Severity (P1 to P4): ", "- Reasoning: ", "", "## 8. Actions", "",
          "- [ ] Purge from mailboxes   - [ ] Block sender/domain/URL   - [ ] Reset credentials of affected users",
          "- [ ] Revoke sessions / check mailbox rules   - [ ] Scan endpoint   - [ ] Notify the reporting user", ""]
    n_susp = sum(1 for c in checks if c["status"] == "SUSPICIOUS")
    L += ["_Automatic summary: %d suspicious sender/auth observation(s)._" % n_susp, ""]
    return "\n".join(L)


def summary(x: Dict) -> Dict:
    checks = sender_checks(x)
    return {"suspicious_checks": [c["check"] for c in checks if c["status"] == "SUSPICIOUS"],
            "domains": domain_rows(x), "attachments": [dict(a, notes=attachment_notes(a)) for a in x["atts"]]}


def load(path: str):
    with open(path, "rb") as fh:
        return email.message_from_binary_file(fh, policy=policy.default)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Create a pre-filled phishing investigation checklist from an .eml file.")
    p.add_argument("eml")
    p.add_argument("-o", "--output", help="write Markdown here instead of printing")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    text = render(extract(load(a.eml)), os.path.basename(a.eml))
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("Checklist written to " + a.output)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
