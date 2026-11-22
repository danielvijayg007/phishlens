"""PhishLens - rule-based phishing email analyzer (standard library only).

Parses a .eml file, extracts evidence (headers, URLs, attachments), applies
transparent heuristics, and returns a risk score with the reasons behind it.
This is a triage aid for analysts, not a verdict engine.
"""
import email
import hashlib
import ipaddress
import re
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URGENCY_WORDS = [
    "urgent", "immediately", "action required", "verify your account",
    "suspended", "locked", "within 24 hours", "final notice", "confirm your",
    "unusual activity", "password expires", "click here", "limited time",
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"}
SUSPICIOUS_TLDS = {"top", "xyz", "click", "zip", "mov", "work", "support", "country", "gq", "tk", "ml", "cf"}
RISKY_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "jar", "lnk", "iso", "img", "hta", "msi", "com"}
MACRO_EXT = {"docm", "xlsm", "pptm", "xlam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png"}
BRANDS = {
    "paypal": ["paypal.com"], "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com"],
    "google": ["google.com", "gmail.com"], "amazon": ["amazon.com", "amazon.in"],
    "apple": ["apple.com", "icloud.com"], "netflix": ["netflix.com"], "dhl": ["dhl.com"],
    "linkedin": ["linkedin.com"], "facebook": ["facebook.com", "meta.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"], "hdfc": ["hdfcbank.com"], "icici": ["icicibank.com"],
}


def registered_domain(host: str) -> str:
    """Naive last-two-labels domain (does not handle co.uk style suffixes)."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip("<> ") if "@" in addr else ""


def defang(text: str) -> str:
    return text.replace("http", "hxxp").replace(".", "[.]")


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text, self.pw = [], None, [], False

    def handle_starttag(self, tag, attrs):
        if tag == "input" and (dict(attrs).get("type") or "").lower() == "password":
            self.pw = True
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _lookalike(domain: str):
    """Return the brand a domain imitates, or None."""
    norm = domain.lower().replace("0", "o").replace("1", "l").replace("3", "e").replace("rn", "m")
    for brand, legit in BRANDS.items():
        if brand in norm and not any(domain == d or domain.endswith("." + d) for d in legit):
            return brand
    return None


def analyze(path: str) -> dict:
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=policy.default)

    if not msg.get("From") and not msg.get("Received"):
        raise ValueError("not a valid email (no From or Received header)")

    findings = []  # (points, description, mitre)

    def add(points, text, mitre=None):
        findings.append({"points": points, "reason": text, "mitre": mitre})

    # ---- Headers ----
    display, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    from_dom, reply_dom, rp_dom = domain_of(from_addr), domain_of(reply_to), domain_of(return_path)
    subject = str(msg.get("Subject", ""))

    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    auth_res = {k: (re.search(rf"{k}=(\w+)", auth, re.I).group(1).lower() if re.search(rf"{k}=(\w+)", auth, re.I) else "none")
                for k in ("spf", "dkim", "dmarc")}
    if not auth:
        add(5, "No Authentication-Results header present (sender authentication unverifiable).")
    if auth_res["spf"] in ("fail", "softfail"):
        add(15, f"SPF {auth_res['spf']}: sending server not authorized for the From domain.", "T1566")
    if auth_res["dkim"] == "fail":
        add(15, "DKIM fail: message signature did not validate.", "T1566")
    if auth_res["dmarc"] == "fail":
        add(20, "DMARC fail: message failed domain alignment policy.", "T1566")
    if reply_dom and from_dom and registered_domain(reply_dom) != registered_domain(from_dom):
        add(15, f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom}).", "T1566")
    if rp_dom and from_dom and registered_domain(rp_dom) != registered_domain(from_dom):
        add(10, f"Return-Path domain ({rp_dom}) differs from From domain ({from_dom}).")
    for brand, legit in BRANDS.items():
        if brand in display.lower() and from_dom and not any(from_dom == d or from_dom.endswith("." + d) for d in legit):
            add(20, f"Display-name spoofing: name mentions '{brand}' but sender domain is {from_dom}.", "T1656")
            break
    if from_dom and from_dom.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        add(10, f"Sender domain uses a commonly abused TLD (.{from_dom.rsplit('.', 1)[-1]}): {from_dom}.", "T1566")
    received_ips = []
    for hop in msg.get_all("Received", []):
        for ip in re.findall(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?", str(hop)):
            try:
                if ipaddress.ip_address(ip).is_global:
                    received_ips.append(ip)
            except ValueError:
                pass

    # ---- Body ----
    body_text, body_html = "", ""
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.get_filename():
            continue
        if ctype == "text/plain":
            body_text += part.get_content()
        elif ctype == "text/html":
            body_html += part.get_content()
    haystack = (subject + " " + body_text + " " + re.sub(r"<[^>]+>", " ", body_html)).lower()
    hits = [w for w in URGENCY_WORDS if w in haystack]
    if len(hits) >= 2:
        add(10, f"Urgency / pressure language: {', '.join(hits[:5])}.", "T1566")

    # ---- URLs ----
    links = []
    parser = _LinkParser()
    parser.feed(body_html)
    links.extend(parser.links)
    if parser.pw:
        add(20, "HTML password field inside the email body (credential-harvesting form).", "T1566")
    for url in re.findall(r"https?://[^\s<>\"')]+", body_text):
        links.append((url, ""))
    urls, seen = [], set()
    for href, text in links:
        if href in seen or not href.lower().startswith("http"):
            continue
        seen.add(href)
        host = (urlparse(href).hostname or "").lower()
        urls.append({"url": href, "host": host, "text": text})
        if "@" in urlparse(href).netloc:
            add(15, "URL contains '@' (userinfo trick hides the real destination host).", "T1566.002")
        shown = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text.lower())
        if shown and registered_domain(shown.group(1)) != registered_domain(host):
            add(25, f"Link text shows '{shown.group(1)}' but points to {host}.", "T1566.002")
        try:
            ipaddress.ip_address(host)
            add(20, f"URL uses a raw IP address ({host}).", "T1566.002")
        except ValueError:
            if host in SHORTENERS:
                add(10, f"URL shortener used ({host}); real destination hidden.", "T1566.002")
            if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
                add(10, f"Link uses a commonly abused TLD (.{host.rsplit('.', 1)[-1]}): {host}.", "T1566.002")
            if "xn--" in host:
                add(15, f"Punycode (possible homograph) domain: {host}.", "T1566.002")
            brand = _lookalike(host)
            if brand:
                add(15, f"Lookalike domain imitating '{brand}': {host}.", "T1566.002")
        if href.lower().startswith("http://"):
            add(5, f"Unencrypted HTTP link: {host}.")

    # ---- Attachments ----
    attachments = []
    for part in msg.iter_attachments():
        name = part.get_filename() or "unnamed"
        data = part.get_payload(decode=True) or b""
        parts = name.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        attachments.append({"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "type": part.get_content_type()})
        if len(parts) > 2 and parts[-2] in DOC_EXT and ext in RISKY_EXT:
            add(25, f"Double extension on attachment '{name}' (disguised executable).", "T1036.007")
        elif ext in RISKY_EXT:
            add(25, f"Potentially executable attachment: '{name}'.", "T1566.001")
        elif ext in MACRO_EXT:
            add(20, f"Macro-enabled Office attachment: '{name}'.", "T1566.001")
        elif ext in ARCHIVE_EXT:
            add(10, f"Archive attachment (may hide payload): '{name}'.", "T1566.001")

    score = min(100, sum(f["points"] for f in findings))
    verdict = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    hosts = sorted({u["host"] for u in urls if u["host"]})
    return {
        "file": path, "subject": subject, "display_name": display, "from": from_addr,
        "reply_to": reply_to, "return_path": return_path, "auth": auth_res,
        "received_public_ips": sorted(set(received_ips)),
        "received": [" ".join(str(h).split())[:220] for h in msg.get_all("Received", [])][::-1], "score": score, "verdict": verdict,
        "findings": sorted(findings, key=lambda f: -f["points"]), "urls": urls, "attachments": attachments,
        "iocs": {"domains": hosts, "ips": sorted(set(received_ips)), "hashes": [a["sha256"] for a in attachments]},
    }
