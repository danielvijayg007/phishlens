"""OPTIONAL enrichment: VirusTotal hash lookup (needs free API key in VT_API_KEY).
Not exercised in the offline build environment - test it yourself before relying on it."""
import json, os, urllib.request, urllib.error

def lookup_hash(sha256: str):
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"error": "VT_API_KEY not set"}
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            stats = json.load(resp)["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0)}
    except urllib.error.HTTPError as ex:
        return {"error": "not found in VirusTotal" if ex.code == 404 else f"HTTP {ex.code}"}
    except Exception as ex:  # network issues etc.
        return {"error": str(ex)}
