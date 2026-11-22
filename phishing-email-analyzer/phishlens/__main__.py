import argparse, os, pathlib, sys
from .analyzer import analyze
from .report import to_console, to_html, to_json


def collect(path):
    if os.path.isdir(path):
        return sorted(str(p) for p in pathlib.Path(path).glob("*.eml"))
    return [path]


def main():
    # Windows consoles default to cp1252; emoji in subjects would crash printing.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="phishlens", description="Analyze .eml file(s) for phishing indicators.")
    ap.add_argument("path", help="a .eml file, or a folder of .eml files (batch mode)")
    ap.add_argument("--json", metavar="FILE", help="write JSON report (single file) or all results (folder)")
    ap.add_argument("--html", metavar="FILE", help="write HTML report (single file only)")
    ap.add_argument("--dashboard", metavar="FILE", help="write interactive HTML dashboard for all analysed emails")
    ap.add_argument("--vt", action="store_true", help="look up attachment hashes on VirusTotal (needs VT_API_KEY)")
    a = ap.parse_args()

    files = collect(a.path)
    if not files:
        sys.exit(f"No .eml files found in {a.path}")
    results, errors = [], []
    for f in files:
        try:
            results.append(analyze(f))
        except Exception as ex:  # one bad file must not stop a batch
            errors.append((f, str(ex)))

    if len(files) == 1 and results:
        r = results[0]
        print(to_console(r))
        if a.vt:
            from .vt import lookup_hash
            for h in r["iocs"]["hashes"]:
                print(f"\nVirusTotal {h[:16]}...: {lookup_hash(h)}")
        if a.html:
            pathlib.Path(a.html).write_text(to_html(r), encoding="utf-8")
    else:
        print(f"{'FILE':<42} {'VERDICT':<8} SCORE")
        for r in sorted(results, key=lambda r: -r["score"]):
            print(f"{os.path.basename(r['file'])[:41]:<42} {r['verdict']:<8} {r['score']}")
        for f, e in errors:
            print(f"ERROR {os.path.basename(f)}: {e}")
        print(f"\n{len(results)} analysed, {len(errors)} failed.")

    if a.json:
        import json
        payload = results[0] if len(results) == 1 and len(files) == 1 else results
        pathlib.Path(a.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if a.dashboard:
        from .dashboard import build_dashboard
        pathlib.Path(a.dashboard).write_text(build_dashboard(results, errors), encoding="utf-8")
        print(f"Dashboard written to {a.dashboard}")


main()
