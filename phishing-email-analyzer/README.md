# PhishLens - Phishing Email Analyzer

A command-line tool that triages suspicious emails the way a Tier 1 SOC analyst does:
it parses a `.eml` file, extracts evidence, scores the risk with transparent rules, and
outputs defanged IOCs plus a console, JSON or HTML report.

## Tech stack
- **Language:** Python 3.9+
- **Libraries:** standard library only (`email`, `html.parser`, `urllib`, `hashlib`, `ipaddress`, `re`, `argparse`, `unittest`)
- **Optional enrichment:** VirusTotal API v3 (free key, via `VT_API_KEY`)
- **Web:** Python `http.server` (ThreadingHTTPServer), `fetch` API, drag-and-drop upload
- **Output:** console text, JSON, standalone HTML report, interactive HTML dashboard (vanilla JavaScript + inline SVG, no external libraries)
- **Frameworks:** MITRE ATT&CK mapping (T1566.001, T1566.002, T1036.007, T1656)
- **Tooling:** Git/GitHub, `unittest`

## What it checks
| Area | Checks |
|---|---|
| Headers | SPF / DKIM / DMARC results, From vs Reply-To vs Return-Path mismatch, display-name brand spoofing, public IPs in Received |
| Body | Urgency / pressure language |
| URLs | Link text vs real destination, raw-IP URLs, shorteners, abused TLDs, punycode, lookalike brand domains, plain HTTP |
| Attachments | SHA-256, risky and double extensions, macro-enabled Office files, archives |
| Output | Risk score (0-100), LOW / MEDIUM / HIGH, reasons with points, MITRE IDs, defanged IOCs |

## Usage
```
python -m phishlens samples                                   # batch: analyse every .eml in a folder
python -m phishlens samples --dashboard reports/dashboard.html  # batch + interactive dashboard
python -m phishlens samples/phish_credential_harvest.eml
python -m phishlens samples/phish_credential_harvest.eml --html reports/out.html --json reports/out.json
python -m phishlens suspicious.eml --vt        # optional VirusTotal hash lookup
python -m unittest discover -s tests -v        # run tests
```
How to get a real `.eml`: in Gmail, open the message -> three dots -> *Download message*; in Outlook, *Save As* `.msg`/`.eml`.

## Web app (runs locally)
```
python -m phishlens.webapp
```
Opens http://127.0.0.1:8000 in your browser. Drag and drop one or more `.eml` files and the dashboard updates live.
- Standard-library `http.server` backend, vanilla JavaScript front end, no dependencies.
- Listens on 127.0.0.1 only; uploads are analysed from a temp file that is deleted straight away (nothing stored); 10 MB limit.
- POST requires a custom header; the page inserts email text with `textContent` (no HTML injection).
- **Downloads** (respect the current filter): CSV, JSON, combined HTML report, PDF (print dialog), plus a per-email report.
- **Analyst triage:** label each email Phishing / Legitimate / Follow up and add notes; labels and notes go into every export.
  The "Agrees with your labels" card compares PhishLens verdicts with your labels, which gives you real accuracy numbers.
- CSV cells starting with = + - @ are prefixed with ' to prevent spreadsheet formula injection.
- "Load demo emails" analyses the bundled samples folder.
- **Score breakdown:** gauge plus a stacked bar showing which finding categories add points.
- **IOC tools:** copy defanged indicators, open a VirusTotal search (user-initiated; it sends the indicator to VirusTotal), export all IOCs as `iocs.txt`.
- **Paste raw email** (for webmail 'view source') and **import a saved session** (JSON export).
- **Mail route:** the Received chain, oldest hop first. **Light/dark** theme toggle.
- **Newer detections:** password field in an email body, and '@' userinfo URLs that hide the real host.
- Do not host this publicly with real emails without adding authentication and HTTPS.

## Dashboard
`--dashboard` produces one self-contained HTML file (no internet needed) with:
KPI cards, a verdict donut chart, the most common findings, top domains in links, a "How it works" panel,
and a sortable, searchable, filterable table. Click any row to see its findings, links, attachments and sender fields.
Files that are not valid emails are listed separately instead of being scored.
Email-derived text is inserted with `textContent`, never `innerHTML`, so a malicious email cannot run script in the dashboard.

## How scoring works
Each finding adds points (for example DMARC fail +20, link-text mismatch +25, double-extension attachment +25).
The total is capped at 100: **>=60 HIGH, 30-59 MEDIUM, <30 LOW**.
The weights are my own judgement and are easy to change in `analyzer.py`.

## Limitations (be upfront about these)
- Rule-based heuristics, not machine learning; it will miss novel or well-crafted phishing and can false-positive on odd but legitimate mail.
- Domain handling uses a naive "last two labels" rule (not a full public-suffix list).
- Does not open links, detonate attachments, or do sandbox analysis.
- Authentication results come from the receiving server's header; a forged header can lie.
- Sample emails are fictional, using documentation IP ranges. Never commit real victim emails.

## Ideas to extend
URL reputation lookups, a public-suffix library, YARA scanning of attachments, a small Flask web UI, batch mode for a folder of emails.

## Results (fill in after you test)
> Number of emails tested, detections, false positives found, and what you tuned.
