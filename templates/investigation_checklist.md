# Phishing investigation checklist (blank template)

Case ID: ______  Reported by: ______  Date/time: ______

## 1. Preserve the evidence
- [ ] Got the **original email** as `.eml` (not a screenshot) so the headers are intact
- [ ] Did **not** click links or open attachments on a normal workstation

## 2. Headers
- From: ______  Reply-To: ______  Return-Path: ______
- Public IP(s) in the `Received` chain (read bottom to top): ______
- SPF: ____  DKIM: ____  DMARC: ____  (and do they align with the visible From domain?)

## 3. Sender checks
- [ ] From and Reply-To / Return-Path domains match
- [ ] Display name matches the real address
- [ ] Not an executive name on a free mailbox (gmail, outlook, ...)
- [ ] Sender domain is not a look-alike (`micr0soft`, `paypa1`, extra words like `-verify`)
- [ ] Is this a first-time sender for the recipient?

## 4. Links
- [ ] Hovered or expanded every link (text vs real destination)
- [ ] Checked each domain: age (WHOIS), reputation (VirusTotal / urlscan.io)
- [ ] Looked for raw IPs, shorteners, punycode (`xn--`), odd TLDs, `user@host` tricks

## 5. Attachments
- [ ] Listed file names and types (double extension? script? macro? HTML? archive?)
- [ ] Calculated SHA-256 and searched it (do not upload private files)
- [ ] Detonated in a sandbox if needed

## 6. Content
- [ ] Unexpected? Urgent? Secret? Asks for credentials, payment or gift cards?
- [ ] Fits how this sender normally behaves?

## 7. Blast radius
- Other recipients: ______
- Opened: ______  Clicked: ______  Entered credentials / opened attachment: ______

## 8. Verdict and actions
- [ ] Phishing   [ ] Spam   [ ] Legitimate (false positive)   [ ] Escalate
- Severity (P1-P4): ____   Reasoning: ______
- [ ] Purge   [ ] Block sender/domain/URL   [ ] Reset credentials   [ ] Revoke sessions / check mailbox rules   [ ] Scan endpoint   [ ] Tell the user
