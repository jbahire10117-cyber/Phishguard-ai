"""
Quick test verification script for URLDetector
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from detector import URLDetector

d = URLDetector()
test_cases = [
    ("https://www.google.com", "Safe Google"),
    ("https://www.g00gle.com/search", "Homoglyph Google"),
    ("http://paypa1-account-security.xyz/login.php", "Typosquat PayPal + Risky TLD"),
    ("http://paypal.com.verify-billing-user.cam/signin", "Subdomain Spoofing"),
    ("http://192.168.1.55/bank-auth/", "Direct IP Address"),
    ("http://google.com@evil-site.com/steal", "@ Symbol Trick"),
    ("https://freeprize.top/update.exe", "Dangerous Extension + Risky TLD"),
    ("Your delivery package is on hold! Click http://dhl-express-tracking.club/claim to pay fee.", "SMS Smishing Extraction")
]

for url_text, label in test_cases:
    res = d.analyze(url_text, resolve_shortener=False)
    print(f"[{label}]")
    print(f"  Target: {res['url']}")
    print(f"  Verdict: {res['verdict']} | Score: {res['score']}/100")
    print(f"  Tags: {res['threat_tags']}")
    print(f"  Key Reason: {res['reasons'][0] if res['reasons'] else 'None'}\n")
