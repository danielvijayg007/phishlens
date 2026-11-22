import unittest, pathlib
from phishlens.analyzer import analyze, registered_domain, defang

S = pathlib.Path(__file__).resolve().parent.parent / "samples"

class T(unittest.TestCase):
    def test_credential_harvest_is_high(self):
        r = analyze(str(S / "phish_credential_harvest.eml"))
        self.assertEqual(r["verdict"], "HIGH")
        reasons = " ".join(f["reason"] for f in r["findings"])
        self.assertIn("Display-name spoofing", reasons)
        self.assertIn("Link text shows", reasons)
        self.assertIn("raw IP", reasons)

    def test_attachment_double_extension(self):
        r = analyze(str(S / "phish_malicious_attachment.eml"))
        self.assertIn("Double extension", " ".join(f["reason"] for f in r["findings"]))
        self.assertEqual(len(r["iocs"]["hashes"]), 1)
        self.assertIn(r["verdict"], ("MEDIUM", "HIGH"))

    def test_legit_is_low(self):
        r = analyze(str(S / "legit_meeting_notes.eml"))
        self.assertEqual(r["verdict"], "LOW")

    def test_junk_file_is_rejected(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".eml", delete=False) as fh:
            fh.write("just some junk text")
        try:
            with self.assertRaises(ValueError):
                analyze(fh.name)
        finally:
            os.unlink(fh.name)

    def test_password_form_and_at_url(self):
        r = analyze(str(S / "phish_password_form.eml"))
        reasons = " ".join(f["reason"] for f in r["findings"])
        self.assertIn("password field", reasons)
        self.assertIn("'@'", reasons)
        self.assertEqual(r["verdict"], "HIGH")

    def test_helpers(self):
        self.assertEqual(registered_domain("a.b.example.com"), "example.com")
        self.assertEqual(defang("http://evil.com"), "hxxp://evil[.]com")

if __name__ == "__main__":
    unittest.main()
