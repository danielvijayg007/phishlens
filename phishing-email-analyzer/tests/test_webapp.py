import json, pathlib, threading, unittest, urllib.error, urllib.request
from phishlens.webapp import make_server

S = pathlib.Path(__file__).resolve().parent.parent / "samples"

class W(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = make_server(0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def post(self, body, headers=None, name="x.eml"):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/analyze?name={name}", data=body, method="POST", headers=headers or {})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_index_page(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/") as r:
            page = r.read().decode()
        self.assertIn("const WEB_MODE = true", page)

    def test_analyze_phish(self):
        code, out = self.post((S / "phish_credential_harvest.eml").read_bytes(), {"X-PhishLens": "1"})
        self.assertEqual(code, 200); self.assertEqual(out["verdict"], "HIGH")

    def test_requires_header(self):
        code, _ = self.post(b"data")
        self.assertEqual(code, 403)

    def test_junk_rejected(self):
        code, out = self.post(b"just junk", {"X-PhishLens": "1"})
        self.assertEqual(code, 400); self.assertIn("not a valid email", out["error"])

if __name__ == "__main__":
    unittest.main()
