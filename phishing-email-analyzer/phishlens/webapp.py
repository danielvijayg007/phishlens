"""Local web app for PhishLens (standard library only).

Run:  python -m phishlens.webapp            (then open http://127.0.0.1:8000)

Security choices:
- Binds to 127.0.0.1 only, so it is not reachable from other machines.
- Uploaded bytes are analysed from a temp file that is deleted immediately; nothing is stored.
- 10 MB upload limit.
- POST requires a custom header, which browsers will not send cross-site without permission.
- Emails are never rendered as HTML; the page inserts text with textContent.
"""
import argparse
import json
import os
import tempfile
import webbrowser
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .analyzer import analyze
from .dashboard import build_dashboard, prepare

MAX_BYTES = 10 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "PhishLens"

    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlparse(self.path).path == "/":
            self._send(200, build_dashboard([], [], web_mode=True), "text/html")
        elif urlparse(self.path).path == "/demo":
            folder = Path(__file__).resolve().parent.parent / "samples"
            out = []
            for f in sorted(folder.glob("*.eml")):
                try:
                    out.append(prepare([analyze(str(f))], [])["emails"][0])
                except Exception:
                    pass
            self._send(200, json.dumps(out))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        url = urlparse(self.path)
        if url.path != "/analyze":
            return self._send(404, json.dumps({"error": "not found"}))
        if self.headers.get("X-PhishLens") != "1":
            return self._send(403, json.dumps({"error": "missing X-PhishLens header"}))
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return self._send(400, json.dumps({"error": "empty upload"}))
        if length > MAX_BYTES:
            return self._send(413, json.dumps({"error": "file too large (10 MB limit)"}))
        raw = self.rfile.read(length)
        name = os.path.basename(parse_qs(url.query).get("name", ["upload.eml"])[0]) or "upload.eml"
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".eml")
        try:
            tmp.write(raw)
            tmp.close()
            result = analyze(tmp.name)
            result["file"] = name
            self._send(200, json.dumps(prepare([result], [])["emails"][0]))
        except Exception as ex:
            self._send(400, json.dumps({"error": str(ex)}))
        finally:
            tmp.close()
            os.unlink(tmp.name)

    def log_message(self, fmt, *args):
        print("[PhishLens]", fmt % args)


def make_server(port=8000):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    ap = argparse.ArgumentParser(prog="phishlens.webapp", description="Run the PhishLens web app locally.")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    server = make_server(a.port)
    url = f"http://127.0.0.1:{a.port}"
    print(f"PhishLens web app running at {url}  (press Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
