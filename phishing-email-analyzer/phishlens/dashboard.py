"""Batch dashboard: turns many analysis results into one interactive, self-contained HTML file.

All email-derived text is inserted into the page with textContent (never innerHTML),
because email content is untrusted and must not be able to run script in the dashboard.
"""
import json
import os
from datetime import datetime

CATEGORIES = [
    ("SPF", "SPF failure"), ("DKIM", "DKIM failure"), ("DMARC", "DMARC failure"),
    ("No Authentication-Results", "No auth header"), ("Reply-To", "Reply-To mismatch"),
    ("Return-Path", "Return-Path mismatch"), ("Display-name", "Display-name spoofing"),
    ("Urgency", "Urgency language"), ("Link text", "Link text mismatch"),
    ("raw IP", "Raw-IP URL"), ("shortener", "URL shortener"), ("abused TLD", "Abused TLD"),
    ("Punycode", "Punycode domain"), ("Lookalike", "Lookalike domain"), ("Unencrypted", "HTTP link"), ("password field", "Password form"), ("'@'", "@ in URL"),
    ("Double extension", "Double extension"), ("executable attachment", "Executable attachment"),
    ("Macro-enabled", "Macro attachment"), ("Archive", "Archive attachment"),
]


def categorize(reason: str) -> str:
    for needle, label in CATEGORIES:
        if needle.lower() in reason.lower():
            return label
    return "Other"


def prepare(results, errors):
    rows = []
    for r in results:
        r = dict(r)
        r["name"] = os.path.basename(r["file"])
        r["findings"] = [dict(f, category=categorize(f["reason"])) for f in r["findings"]]
        rows.append(r)
    return {"generated": datetime.now().strftime("%Y-%m-%d %H:%M"), "emails": rows,
            "errors": [{"file": os.path.basename(p), "error": e} for p, e in errors]}


def build_dashboard(results, errors=(), web_mode=False):
    data = json.dumps(prepare(results, errors)).replace("</", "<\\/")
    return TEMPLATE.replace("__DATA__", data).replace("__WEBMODE__", "true" if web_mode else "false")


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishLens Dashboard</title>
<style>
:root{--bg:#f5f7fa;--card:#fff;--text:#1d2433;--muted:#667085;--line:#e2e6ee;--accent:#1f3a6e;
--high:#b3261e;--med:#b26a00;--low:#1b6e3c;--hbg:#fdecea;--mbg:#fff4e0;--lbg:#e6f4ea}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#10141c;--card:#181e2a;--text:#e6e9f0;--muted:#9aa3b5;--line:#2a3242;--accent:#8fb0ff;
--high:#ff8a80;--med:#ffb74d;--low:#6fd38f;--hbg:#3a1d1b;--mbg:#3a2c12;--lbg:#173323}}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text)}
header{padding:22px 28px;background:linear-gradient(120deg,#1f3a6e,#3b5fb0);display:flex;justify-content:space-between;align-items:center;gap:12px}
h1{margin:0;font-size:24px;color:#fff}header p{margin:4px 0 0;color:#dbe4ff;font-size:13px}
main{max-width:1200px;margin:0 auto;padding:20px 28px}
.grid{display:grid;gap:14px}.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:0 1px 3px rgba(16,24,40,.08)}
.kpi .n{font-size:28px;font-weight:700}.kpi .l{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.two{grid-template-columns:1fr 1.4fr;margin-top:14px}@media(max-width:800px){.two{grid-template-columns:1fr}}
h2{font-size:15px;margin:0 0 10px}
.legend span{display:inline-flex;align-items:center;margin-right:12px;font-size:13px}
.dot{width:10px;height:10px;border-radius:50%;margin-right:5px;display:inline-block}
.barrow{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:13px}
.barrow .lab{width:160px;flex:none}.barrow .bar{flex:1;background:var(--line);height:10px;border-radius:5px;overflow:hidden}
.barrow .bar i{display:block;height:100%;background:var(--accent)}.barrow .cnt{width:24px;text-align:right;color:var(--muted)}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0 10px;align-items:center}
button.f{border:1px solid var(--line);background:var(--card);color:var(--text);padding:6px 12px;border-radius:16px;cursor:pointer;font-size:13px}
button.f.on{background:var(--accent);color:var(--bg);border-color:var(--accent)}
input[type=search]{flex:1;min-width:180px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:9px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{cursor:pointer;color:var(--muted);font-weight:600;user-select:none}tr.row{cursor:pointer}tr.row:hover{background:var(--bg)}
.badge{padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600}
.HIGH{background:var(--hbg);color:var(--high)}.MEDIUM{background:var(--mbg);color:var(--med)}.LOW{background:var(--lbg);color:var(--low)}
.auth span{display:inline-block;font-size:11px;padding:1px 6px;margin-right:3px;border-radius:4px;background:var(--bg);border:1px solid var(--line)}
.auth .bad{color:var(--high);border-color:var(--high)}.auth .ok{color:var(--low)}
.scorebar{width:90px;height:8px;background:var(--line);border-radius:4px;display:inline-block;vertical-align:middle;margin-right:6px;overflow:hidden}
.scorebar i{display:block;height:100%}
.detail td{background:var(--bg)}.detail h3{font-size:13px;margin:10px 0 4px}.detail ul{margin:0;padding-left:18px}
.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}.muted{color:var(--muted)}
.how ol{margin:0;padding-left:20px;font-size:13px;line-height:1.7}
footer{padding:20px 28px;color:var(--muted);font-size:12px;text-align:center}

:root[data-theme=dark]{--bg:#10141c;--card:#181e2a;--text:#e6e9f0;--muted:#9aa3b5;--line:#2a3242;--accent:#8fb0ff;--high:#ff8a80;--med:#ffb74d;--low:#6fd38f;--hbg:#3a1d1b;--mbg:#3a2c12;--lbg:#173323}
.barrow .bar i,.scorebar i{transition:width .5s}.kpi{border-top:3px solid var(--accent)}
.v-HIGH td:first-child{border-left:4px solid var(--high)}.v-MEDIUM td:first-child{border-left:4px solid var(--med)}.v-LOW td:first-child{border-left:4px solid var(--low)}
.strip{display:flex;gap:18px;align-items:center;flex-wrap:wrap;margin-bottom:6px}.stack{display:flex;height:14px;border-radius:7px;overflow:hidden;min-width:260px;flex:1}.stack i{display:block;height:100%}
.chip{display:inline-block;margin:2px 6px 2px 0;font-size:12px}.chip b{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px}
.ioc{display:flex;gap:6px;align-items:center;margin:3px 0}.ioc button,.ioc a{font-size:11px;padding:1px 8px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--accent);cursor:pointer;text-decoration:none}
.toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:#1d2433;color:#fff;padding:9px 18px;border-radius:20px;font-size:13px;z-index:9}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--text);width:min(640px,92vw)}dialog textarea{width:100%;height:220px;font-family:Consolas,monospace;font-size:12px}
</style></head><body>
<header><div><h1>🛡️ PhishLens</h1><p id="meta"></p></div><button class="f" id="themebtn">Light / dark</button></header>
<main>
<div class="grid kpis" id="kpis"></div>
<div class="grid two">
  <div class="card"><h2>Verdict distribution</h2><div id="donut"></div><div class="legend" id="legend" style="margin-top:8px"></div></div>
  <div class="card"><h2>Most common findings</h2><div id="findbars"></div></div>
</div>
<div class="grid two">
  <div class="card"><h2>Top domains seen in links (defanged)</h2><div id="domains"></div></div>
  <div class="card how"><h2>How it works</h2><ol>
    <li><b>Parse</b> the .eml: headers, body (text + HTML), attachments.</li>
    <li><b>Extract</b> evidence: SPF / DKIM / DMARC, sender fields, URLs, file hashes.</li>
    <li><b>Score</b> with transparent rules; each finding adds points (0-100, capped).</li>
    <li><b>Verdict</b>: LOW &lt; 30, MEDIUM 30-59, HIGH &ge; 60.</li>
    <li><b>Report</b>: defanged IOCs plus MITRE ATT&amp;CK IDs for the analyst.</li></ol>
    <p class="muted" style="font-size:12px;margin:10px 0 0">Heuristic triage aid. A LOW score does not prove an email is safe, and a HIGH score does not prove it is malicious.</p></div>
</div>
<div class="card" id="upload" style="display:none;margin-top:14px">
  <h2>Analyse emails</h2>
  <div id="dropzone" style="border:2px dashed var(--line);border-radius:10px;padding:26px;text-align:center;cursor:pointer;color:var(--muted)">
    Drag and drop .eml files here, or click to choose files</div>
  <input type="file" id="fileinput" accept=".eml" multiple style="display:none">
  <div style="margin-top:8px;font-size:13px"><span id="upstatus" class="muted">Files are analysed on this computer and are not stored.</span>
  <button class="f" id="clearbtn" style="float:right">Clear results</button></div>
</div>
<div class="controls" id="controls"></div>
<div class="card" style="padding:4px 8px"><table><thead><tr id="thead"></tr></thead><tbody id="tbody"></tbody></table></div>
<div id="errors"></div>
</main>
<footer>Generated by PhishLens. Email content is untrusted: never click links or open attachments from analysed emails.</footer>
<script>
const DATA = __DATA__;
const WEB_MODE = __WEBMODE__;
const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const defang = s => String(s).replace(/http/g, "hxxp").replace(/\./g, "[.]");
const COLORS = {HIGH: "var(--high)", MEDIUM: "var(--med)", LOW: "var(--low)"};
const emails = DATA.emails;
let filter = "ALL", query = "", sortKey = "score", sortDir = -1, open = new Set();

function agreement() {
  const L = emails.filter(e => e.disposition === "Phishing" || e.disposition === "Legitimate");
  if (!L.length) return "-";
  const ok = L.filter(e => (e.disposition === "Phishing") === (e.verdict !== "LOW")).length;
  return `${ok}/${L.length}`;
}
function renderSummary() {
["kpis", "donut", "legend", "findbars", "domains"].forEach(i => $(i).textContent = "");
$("meta").textContent = WEB_MODE ? `${emails.length} email(s) analysed in this session` : `${emails.length} email(s) analysed - generated ${DATA.generated}`;

// KPIs
const count = v => emails.filter(e => e.verdict === v).length;
const avg = emails.length ? Math.round(emails.reduce((a, e) => a + e.score, 0) / emails.length) : 0;
[["Emails", emails.length], ["High risk", count("HIGH")], ["Medium", count("MEDIUM")], ["Low", count("LOW")], ["Avg score", avg], ["Agrees with your labels", agreement()]].forEach(([l, n]) => {
  const c = el("div", "card kpi"); c.append(el("div", "n", n), el("div", "l", l)); $("kpis").append(c);
});

// Donut
(function () {
  const NS = "http://www.w3.org/2000/svg", R = 52, C = 2 * Math.PI * R;
  const svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "0 0 140 140"); svg.setAttribute("width", "150");
  const bg = document.createElementNS(NS, "circle");
  [["cx", 70], ["cy", 70], ["r", R], ["fill", "none"], ["stroke", "var(--line)"], ["stroke-width", 18]].forEach(([k, v]) => bg.setAttribute(k, v)); svg.append(bg);
  let offset = 0;
  ["HIGH", "MEDIUM", "LOW"].forEach(v => {
    const n = count(v); if (!n) return; const len = C * n / emails.length;
    const c = document.createElementNS(NS, "circle");
    [["cx", 70], ["cy", 70], ["r", R], ["fill", "none"], ["stroke", COLORS[v]], ["stroke-width", 18],
     ["stroke-dasharray", `${len} ${C - len}`], ["stroke-dashoffset", -offset], ["transform", "rotate(-90 70 70)"]].forEach(([k, val]) => c.setAttribute(k, val));
    svg.append(c); offset += len;
  });
  const t = document.createElementNS(NS, "text"); t.setAttribute("x", 70); t.setAttribute("y", 77); t.setAttribute("text-anchor", "middle");
  t.setAttribute("font-size", "22"); t.setAttribute("fill", "currentColor"); t.textContent = emails.length; svg.append(t);
  $("donut").append(svg);
  ["HIGH", "MEDIUM", "LOW"].forEach(v => { const s = el("span"); const d = el("i", "dot"); d.style.background = COLORS[v]; s.append(d, `${v} (${count(v)})`); $("legend").append(s); });
})();

// Bar lists
function bars(target, pairs, max) {
  if (!pairs.length) { target.append(el("div", "muted", "Nothing to show.")); return; }
  pairs.forEach(([label, n]) => {
    const r = el("div", "barrow"); const b = el("div", "bar"); const i = el("i"); i.style.width = (100 * n / max) + "%"; b.append(i);
    r.append(el("div", "lab", label), b, el("div", "cnt", n)); target.append(r);
  });
}
const tally = (items) => { const m = {}; items.forEach(x => m[x] = (m[x] || 0) + 1); return Object.entries(m).sort((a, b) => b[1] - a[1]); };
const fcount = tally(emails.flatMap(e => [...new Set(e.findings.map(f => f.category))])).slice(0, 8);
bars($("findbars"), fcount, fcount.length ? fcount[0][1] : 1);
const dcount = tally(emails.flatMap(e => e.iocs.domains)).slice(0, 8).map(([d, n]) => [defang(d), n]);
bars($("domains"), dcount, dcount.length ? dcount[0][1] : 1);

}

// Controls
const visible = () => emails.filter(e => (filter === "ALL" || e.verdict === filter) &&
  (!query || [e.subject, e.from, e.name, ...e.iocs.domains].join(" ").toLowerCase().includes(query)));
const esc = x => String(x).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
function save(name, text, mime) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], {type: mime})); a.download = name;
  document.body.append(a); a.click(); a.remove();
}
const PAL = ["#1f3a6e", "#b3261e", "#b26a00", "#1b6e3c", "#6b4fbb", "#0e7490", "#9d174d", "#4d7c0f"];
function toast(m) { const t = el("div", "toast", m); document.body.append(t); setTimeout(() => t.remove(), 2200); }
function copy(text) { navigator.clipboard.writeText(text).then(() => toast("Copied"), () => toast("Copy failed")); }
$("themebtn").onclick = () => { const r = document.documentElement; const dark = r.dataset.theme ? r.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; r.dataset.theme = dark ? "light" : "dark"; };
function gauge(score, verdict) {
  const NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "0 0 120 74"); svg.setAttribute("width", "130");
  const mk = (d, col, dash) => { const p = document.createElementNS(NS, "path"); p.setAttribute("d", "M10 62 A50 50 0 0 1 110 62"); p.setAttribute("fill", "none"); p.setAttribute("stroke", col); p.setAttribute("stroke-width", 12); p.setAttribute("stroke-linecap", "round"); if (dash) p.setAttribute("stroke-dasharray", dash); return p; };
  svg.append(mk(0, "var(--line)"), mk(0, COLORS[verdict], `${157 * score / 100} 157`));
  const t = document.createElementNS(NS, "text"); t.setAttribute("x", 60); t.setAttribute("y", 60); t.setAttribute("text-anchor", "middle"); t.setAttribute("font-size", "24"); t.setAttribute("font-weight", "700"); t.setAttribute("fill", "currentColor"); t.textContent = score; svg.append(t); return svg;
}
function summaryStrip(e) {
  const d = el("div", "strip"); d.append(gauge(e.score, e.verdict));
  const pts = {}; e.findings.forEach(f => pts[f.category] = (pts[f.category] || 0) + f.points);
  const total = Object.values(pts).reduce((a, b) => a + b, 0) || 1, box = el("div"); box.style.flex = "1";
  box.append(el("h3", "", "Where the score comes from"));
  const stack = el("div", "stack"), leg = el("div"); Object.entries(pts).forEach(([k, v], i) => {
    const seg = el("i"); seg.style.width = (100 * v / total) + "%"; seg.style.background = PAL[i % PAL.length]; seg.title = `${k}: +${v}`; stack.append(seg);
    const c = el("span", "chip"), sw = el("b"); sw.style.background = PAL[i % PAL.length]; c.append(sw, `${k} +${v}`); leg.append(c);
  });
  box.append(stack, leg); d.append(box); return d;
}
function iocRow(label, value, shown) {
  const r = el("div", "ioc"); r.append(el("span", "mono", `${label}: ${shown}`));
  const c = el("button", "", "Copy"); c.onclick = ev => { ev.stopPropagation(); copy(shown); };
  const v = el("a", "", "VirusTotal"); v.href = "https://www.virustotal.com/gui/search/" + encodeURIComponent(value); v.target = "_blank"; v.rel = "noopener noreferrer"; v.title = "Opens VirusTotal in a new tab (sends this indicator to VirusTotal)";
  r.append(c, v); return r;
}
const csvCell = v => { let t = String(v ?? ""); if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; };
function toCSV(rows) {
  const head = ["file", "subject", "from", "spf", "dkim", "dmarc", "score", "verdict", "analyst_label", "notes", "findings", "domains_defanged"];
  return [head.map(csvCell).join(","), ...rows.map(e => [e.name, e.subject, e.from, e.auth.spf, e.auth.dkim, e.auth.dmarc, e.score, e.verdict,
    e.disposition || "Unreviewed", e.notes || "", e.findings.map(f => f.reason).join(" | "), e.iocs.domains.map(defang).join(" ")].map(csvCell).join(","))].join("\r\n");
}
function reportHTML(rows, print) {
  const sec = e => `<h2>${esc(e.name)} - <span class="${e.verdict}">${e.verdict} (${e.score}/100)</span></h2>
<p><b>Subject:</b> ${esc(e.subject)}<br><b>From:</b> ${esc(e.display_name)} &lt;${esc(e.from)}&gt;<br>
<b>Auth:</b> SPF=${esc(e.auth.spf)} DKIM=${esc(e.auth.dkim)} DMARC=${esc(e.auth.dmarc)}<br>
<b>Analyst label:</b> ${esc(e.disposition || "Unreviewed")}${e.notes ? "<br><b>Notes:</b> " + esc(e.notes) : ""}</p>
<table><tr><th>Points</th><th>Finding</th><th>MITRE</th></tr>${e.findings.map(f => `<tr><td>+${f.points}</td><td>${esc(f.reason)}</td><td>${esc(f.mitre || "")}</td></tr>`).join("") || "<tr><td colspan=3>None</td></tr>"}</table>
<p><b>IOCs (defanged):</b> ${esc([...e.iocs.domains.map(defang), ...e.iocs.hashes].join(", ") || "none")}</p>`;
  return `<!doctype html><html><head><meta charset="utf-8"><title>PhishLens report</title><style>
body{font-family:Arial,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#222}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ccc;padding:6px;text-align:left;font-size:13px}h2{margin-top:2rem;border-bottom:2px solid #1f3a6e}
.HIGH{color:#b3261e}.MEDIUM{color:#b26a00}.LOW{color:#1b6e3c}</style></head><body><h1>PhishLens report</h1>
<p>${rows.length} email(s) - generated ${new Date().toLocaleString()}. Heuristic triage aid: confirm manually before acting.</p>
${rows.map(sec).join("")}${print ? "<script>window.onload=()=>window.print()<\/script>" : ""}</body></html>`;
}
const ctl = $("controls");
["ALL", "HIGH", "MEDIUM", "LOW"].forEach(v => {
  const b = el("button", "f" + (v === "ALL" ? " on" : ""), v === "ALL" ? "All" : v[0] + v.slice(1).toLowerCase());
  b.onclick = () => { filter = v; ctl.querySelectorAll("button").forEach(x => x.classList.remove("on")); b.classList.add("on"); render(); };
  ctl.append(b);
});
const search = el("input"); search.type = "search"; search.placeholder = "Search subject, sender, file or domain...";
search.oninput = () => { query = search.value.toLowerCase(); render(); }; ctl.append(search);
[["CSV", () => save("phishlens.csv", toCSV(visible()), "text/csv")],
 ["JSON", () => save("phishlens.json", JSON.stringify(visible(), null, 2), "application/json")],
 ["Report", () => save("phishlens_report.html", reportHTML(visible()), "text/html")],
 ["PDF", () => { const w = window.open(URL.createObjectURL(new Blob([reportHTML(visible(), true)], {type: "text/html"}))); if (!w) alert("Allow pop-ups to print the PDF."); }]
].forEach(([l, fn]) => { const b = el("button", "f", "Download " + l); b.onclick = () => { if (visible().length) fn(); }; ctl.append(b); });

const iocBtn = el("button", "f", "Download IOCs");
iocBtn.onclick = () => { const rows = visible(); const set = new Set(); rows.forEach(e => { e.iocs.domains.forEach(d => set.add(defang(d))); e.iocs.ips.forEach(i => set.add(defang(i))); e.iocs.hashes.forEach(h => set.add(h)); });
  if (!set.size) return toast("No IOCs to export"); save("iocs.txt", [...set].sort().join("\n") + "\n", "text/plain"); }; ctl.append(iocBtn);
// Table
const COLS = [["name", "File"], ["subject", "Subject"], ["from", "From"], ["auth", "Auth"], ["score", "Score"], ["verdict", "Verdict"]];
COLS.forEach(([k, l]) => {
  const th = el("th", "", l); th.onclick = () => { sortDir = sortKey === k ? -sortDir : (k === "score" ? -1 : 1); sortKey = k; render(); }; $("thead").append(th);
});
function authCell(a) {
  const c = el("div", "auth");
  [["SPF", a.spf], ["DKIM", a.dkim], ["DMARC", a.dmarc]].forEach(([n, v]) => {
    const s = el("span", v === "pass" ? "ok" : (v === "none" ? "" : "bad"), `${n}:${v}`); c.append(s);
  }); return c;
}
function section(title, items, mono) {
  const d = el("div"); d.append(el("h3", "", title));
  if (!items.length) { d.append(el("div", "muted", "None")); return d; }
  const ul = el("ul"); items.forEach(i => ul.append(el("li", mono ? "mono" : "", i))); d.append(ul); return d;
}
function detailRow(e) {
  const tr = el("tr", "detail"), td = el("td"); td.colSpan = COLS.length;
  td.append(summaryStrip(e));
  td.append(section("Findings", e.findings.map(f => `+${f.points}  ${f.reason}` + (f.mitre ? `  [${f.mitre}]` : ""))));
  td.append(section("Links", e.urls.map(u => defang(u.url)), true));
  const ih = el("div"); ih.append(el("h3", "", "Indicators of compromise (defanged)"));
  e.iocs.domains.forEach(d => ih.append(iocRow("domain", d, defang(d)))); e.iocs.hashes.forEach(h => ih.append(iocRow("sha256", h, h)));
  if (!e.iocs.domains.length && !e.iocs.hashes.length) ih.append(el("div", "muted", "None")); td.append(ih);
  td.append(section("Mail route (oldest hop first)", e.received || [], true));
  td.append(section("Attachments", e.attachments.map(a => `${a.name} (${a.size} bytes) sha256:${a.sha256}`), true));
  td.append(section("Sender fields", [`From: ${e.display_name} <${e.from}>`, `Reply-To: ${e.reply_to || "-"}`, `Return-Path: ${e.return_path || "-"}`], true));
  const tri = el("div"); tri.append(el("h3", "", "Analyst triage"));
  const sel = el("select"); ["Unreviewed", "Phishing", "Legitimate", "Follow up"].forEach(o => { const op = el("option", "", o); op.value = o; sel.append(op); });
  sel.value = e.disposition || "Unreviewed"; sel.onchange = () => { e.disposition = sel.value; renderSummary(); };
  const note = el("textarea"); note.rows = 2; note.style.cssText = "width:100%;margin-top:6px"; note.placeholder = "Notes (included in exports)"; note.value = e.notes || ""; note.oninput = () => { e.notes = note.value; };
  const dl = el("button", "f", "Download this report"); dl.style.marginTop = "6px"; dl.onclick = () => save(e.name.replace(/\W+/g, "_") + "_report.html", reportHTML([e]), "text/html");
  tri.append(sel, note, dl); td.append(tri);
  td.onclick = ev => ev.stopPropagation();
  tr.append(td); return tr;
}
function render() {
  const tb = $("tbody"); tb.textContent = "";
  let rows = emails.filter(e => (filter === "ALL" || e.verdict === filter) &&
    (!query || [e.subject, e.from, e.name, ...e.iocs.domains].join(" ").toLowerCase().includes(query)));
  const val = e => sortKey === "auth" ? ["spf", "dkim", "dmarc"].filter(k => e.auth[k] !== "pass").length : e[sortKey];
  rows.sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * sortDir);
  if (!rows.length) { const tr = el("tr"), td = el("td", "muted", "No emails match."); td.colSpan = COLS.length; tr.append(td); tb.append(tr); return; }
  rows.forEach(e => {
    const tr = el("tr", "row v-" + e.verdict); tr.title = "Click for details";
    tr.append(el("td", "", e.name), el("td", "", e.subject), el("td", "mono", e.from));
    const a = el("td"); a.append(authCell(e.auth)); tr.append(a);
    const s = el("td"), sb = el("span", "scorebar"), i = el("i"); i.style.width = e.score + "%"; i.style.background = COLORS[e.verdict]; sb.append(i); s.append(sb, String(e.score)); tr.append(s);
    const v = el("td"); v.append(el("span", "badge " + e.verdict, e.verdict)); tr.append(v);
    tr.onclick = () => { open.has(e.file) ? open.delete(e.file) : open.add(e.file); render(); };
    tb.append(tr); if (open.has(e.file)) tb.append(detailRow(e));
  });
}
renderSummary();
render();
if (WEB_MODE) {
  const up = $("upload"); up.style.display = "block";
  const status = $("upstatus"), inp = $("fileinput"), zone = $("dropzone");
  async function sendFiles(files) {
    for (const f of files) {
      status.textContent = `Analysing ${f.name}...`;
      try {
        const resp = await fetch("/analyze?name=" + encodeURIComponent(f.name), {method: "POST", headers: {"X-PhishLens": "1"}, body: await f.arrayBuffer()});
        const out = await resp.json();
        if (!resp.ok) { status.textContent = `${f.name}: ${out.error}`; continue; }
        out.name = f.name; emails.push(out); renderSummary(); render(); status.textContent = `Done: ${f.name}`;
      } catch (err) { status.textContent = `${f.name}: ${err.message}`; }
    }
  }
  const demo = el("button", "f", "Load demo emails");
  demo.onclick = async () => { const r = await fetch("/demo"); (await r.json()).forEach(x => emails.push(x)); renderSummary(); render(); status.textContent = "Demo emails loaded."; };
  $("controls").append(demo);
  const dlg = document.createElement("dialog"); dlg.innerHTML = "<h2>Paste raw email</h2><p class='muted' style='font-size:13px'>Paste the full source (headers and body), for example from Yahoo or Outlook 'view source'.</p><textarea id='rawtxt'></textarea><p><button class='f' id='rawgo'>Analyse</button> <button class='f' id='rawno'>Cancel</button></p>";
  document.body.append(dlg);
  const paste = el("button", "f", "Paste raw email"); paste.onclick = () => dlg.showModal(); $("controls").append(paste);
  dlg.querySelector("#rawno").onclick = () => dlg.close();
  dlg.querySelector("#rawgo").onclick = () => { const t = dlg.querySelector("#rawtxt").value; if (t.trim()) sendFiles([new File([t], "pasted_email.eml")]); dlg.close(); };
  const imp = el("input"); imp.type = "file"; imp.accept = ".json"; imp.style.display = "none"; document.body.append(imp);
  const impb = el("button", "f", "Import session"); impb.onclick = () => imp.click(); $("controls").append(impb);
  imp.onchange = async () => { try { const d = JSON.parse(await imp.files[0].text()); (Array.isArray(d) ? d : [d]).forEach(x => { if (x && x.findings && x.iocs) emails.push(x); }); renderSummary(); render(); toast("Session imported"); } catch (err) { toast("Not a PhishLens JSON file"); } imp.value = ""; };
  inp.onchange = () => { sendFiles([...inp.files]); inp.value = ""; };
  zone.ondragover = ev => { ev.preventDefault(); zone.style.borderColor = "var(--accent)"; };
  zone.ondragleave = () => { zone.style.borderColor = "var(--line)"; };
  zone.ondrop = ev => { ev.preventDefault(); zone.style.borderColor = "var(--line)"; sendFiles([...ev.dataTransfer.files]); };
  zone.onclick = () => inp.click();
  $("clearbtn").onclick = () => { emails.length = 0; open.clear(); renderSummary(); render(); status.textContent = "Cleared."; };
}
if (DATA.errors.length) {
  const c = el("div", "card"); c.style.marginTop = "14px"; c.append(el("h2", "", "Files that could not be analysed"));
  DATA.errors.forEach(x => c.append(el("div", "mono", `${x.file}: ${x.error}`))); $("errors").append(c);
}
</script></body></html>"""
