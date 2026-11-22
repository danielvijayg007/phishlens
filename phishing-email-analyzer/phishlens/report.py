"""Console, JSON and HTML report output."""
import html
import json
from .analyzer import defang

def to_console(r: dict) -> str:
    L = [f"File:     {r['file']}", f"Subject:  {r['subject']}",
         f"From:     {r['display_name']} <{r['from']}>",
         f"Auth:     SPF={r['auth']['spf']}  DKIM={r['auth']['dkim']}  DMARC={r['auth']['dmarc']}",
         f"RISK:     {r['verdict']} ({r['score']}/100)", "", "Findings:"]
    L += [f"  +{f['points']:<3} {f['reason']}" + (f"  [{f['mitre']}]" if f['mitre'] else "") for f in r["findings"]] or ["  none"]
    L += ["", "IOCs (defanged):"]
    L += [f"  domain: {defang(d)}" for d in r["iocs"]["domains"]]
    L += [f"  ip:     {defang(i)}" for i in r["iocs"]["ips"]]
    L += [f"  sha256: {h}" for h in r["iocs"]["hashes"]]
    return "\n".join(L)

def to_json(r: dict) -> str:
    return json.dumps(r, indent=2)

def to_html(r: dict) -> str:
    e = html.escape
    color = {"HIGH": "#b3261e", "MEDIUM": "#b26a00", "LOW": "#1b6e3c"}[r["verdict"]]
    rows = "".join(f"<tr><td>+{f['points']}</td><td>{e(f['reason'])}</td><td>{e(f['mitre'] or '')}</td></tr>" for f in r["findings"])
    iocs = "".join(f"<li>{e(defang(x))}</li>" for x in r["iocs"]["domains"] + r["iocs"]["ips"]) + \
           "".join(f"<li>sha256: {e(h)}</li>" for h in r["iocs"]["hashes"])
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>PhishLens report</title>
<style>body{{font-family:Arial,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#222}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;text-align:left}}
.badge{{background:{color};color:#fff;padding:4px 12px;border-radius:4px}}</style></head><body>
<h1>PhishLens analysis</h1><p><span class="badge">{r['verdict']} - {r['score']}/100</span></p>
<p><b>Subject:</b> {e(r['subject'])}<br><b>From:</b> {e(r['display_name'])} &lt;{e(r['from'])}&gt;<br>
<b>Auth:</b> SPF={r['auth']['spf']} DKIM={r['auth']['dkim']} DMARC={r['auth']['dmarc']}</p>
<h2>Findings</h2><table><tr><th>Points</th><th>Reason</th><th>MITRE</th></tr>{rows}</table>
<h2>IOCs (defanged)</h2><ul>{iocs}</ul>
<p><i>Heuristic triage aid. Confirm manually before taking action.</i></p></body></html>"""
