"""
Configuration and Threat Intelligence datasets for PhishGuard AI.
"""

import os
import json
from pathlib import Path

# Paths
APP_DIR = Path(r"C:\Users\ahire\.gemini\antigravity\scratch\phishguard_app")
SETTINGS_FILE = APP_DIR / "settings.json"
HISTORY_FILE = APP_DIR / "scan_history.json"

# Top Phished Brands (Targeted for Typosquatting / Homoglyph / Subdomain Spoofing)
TOP_BRANDS = {
    "google": ["google.com", "accounts.google.com", "drive.google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "login.microsoftonline.com", "office.com", "live.com", "outlook.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"],
    "hsbc": ["hsbc.com"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "metamask": ["metamask.io"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "whatsapp": ["whatsapp.com", "web.whatsapp.com"],
    "telegram": ["telegram.org", "t.me"],
    "discord": ["discord.com", "discord.gg"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "usps": ["usps.com"],
    "ups": ["ups.com"],
    "ebay": ["ebay.com"],
    "spotify": ["spotify.com"],
    "yahoo": ["yahoo.com", "mail.yahoo.com"]
}

# Suspicious / High-Abuse Top-Level Domains (TLDs) frequently used in disposable phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "cam", "buzz", "click", "monster", "club", "work", "rest", "icu",
    "sbs", "cfd", "gq", "tk", "ml", "ga", "cf", "fit", "link", "live", "loan",
    "mobi", "stream", "win", "bid", "country", "stream", "surf", "space", "shop",
    "press", "vip", "uno", "boats", "date", "racing", "review", "faith", "download",
    "accountant", "cricket", "science", "party", "trade", "webcam", "zip", "mov"
}

# Strictly Regulated / Reputable TLDs
TRUSTED_TLDS = {"gov", "mil", "edu", "ac.uk", "gov.uk", "gov.in", "nic.in"}

# Common URL Shortener Domains
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "tiny.cc",
    "shorte.st", "rebrand.ly", "buff.ly", "adf.ly", "qr.ae", "lnkd.in",
    "soo.gd", "s.id", "v.gd", "clck.ru", "shorturl.at", "trib.al"
}

# High-Risk Phishing Keywords (SMS/Email triggers)
PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "log-in", "verify", "verification", "secure",
    "security", "update", "banking", "wallet", "kyc", "account", "recover",
    "recovery", "password", "authenticate", "auth", "confirm", "confirmation",
    "urgent", "alert", "suspended", "unusual", "refund", "invoice", "support",
    "billing", "gift", "bonus", "claim", "free", "winner", "lottery", "prize",
    "crypto", "airdrop", "reset", "deactivation", "validate", "customer-service",
    "webmail", "portal", "otp", "passcode", "credit-card", "re-activate"
]

# Risky executable or payload extensions
DANGEROUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".vbs", ".iso", ".zip", ".apk", ".dmg", ".hta",
    ".ps1", ".rar", ".7z", ".cmd", ".jar", ".msi", ".dll", ".reg"
]

# Default Safe Domain Whitelist (Pre-verified)
DEFAULT_WHITELIST = [
    "google.com", "youtube.com", "microsoft.com", "apple.com", "amazon.com",
    "wikipedia.org", "github.com", "gitlab.com", "stackoverflow.com",
    "linkedin.com", "reddit.com", "netflix.com", "paypal.com", "chase.com",
    "yahoo.com", "duckduckgo.com", "cloudflare.com", "zoom.us", "dropbox.com",
    "spotify.com", "slack.com", "notion.so", "figma.com", "canva.com",
    "whatsapp.com", "telegram.org", "instagram.com", "facebook.com", "x.com"
]

# Default Known Phishing / Malware Blacklist
DEFAULT_BLACKLIST = [
    "login-apple-security.com",
    "paypal-verify-account.xyz",
    "wellsfarg0-online.com",
    "netflix-update-billing.top",
    "google-docs-drive-auth.club",
    "secure-chase-banking-alert.cam"
]

# Visual Character Replacements / Homoglyphs Mapping
HOMOGLYPH_REPLACEMENTS = {
    '0': 'o',
    '1': 'l', # or 'i'
    '3': 'e',
    '4': 'a',
    '5': 's',
    '8': 'b',
    '@': 'a',
    '$': 's',
    'vv': 'w',
    'rn': 'm',
    'cl': 'd'
}

# Cyrillic / Latin Lookalikes (Unicode homoglyphs)
CYRILLIC_LOOKALIKES = {
    '\u0430': 'a',  # Cyrillic small letter a
    '\u0441': 'c',  # Cyrillic small letter es
    '\u0435': 'e',  # Cyrillic small letter ie
    '\u0456': 'i',  # Cyrillic small letter byelorussian-ukrainian i
    '\u0458': 'j',  # Cyrillic small letter je
    '\u043e': 'o',  # Cyrillic small letter o
    '\u0440': 'p',  # Cyrillic small letter er
    '\u0455': 's',  # Cyrillic small letter dze
    '\u0443': 'y',  # Cyrillic small letter u
    '\u0445': 'x',  # Cyrillic small letter ha
    '\u045d': 'i',
}

# Default App Settings
DEFAULT_SETTINGS = {
    "background_guard_enabled": True,
    "clipboard_sentinel_enabled": True,
    "hover_inspector_enabled": True,
    "play_sound_alert": True,
    "hover_dwell_time_ms": 300,
    "popup_duration_sec": 6,
    "show_popup_for_safe_urls": True,
    "resolve_shorteners": True,
    "theme": "dark",
    "custom_whitelist": [],
    "custom_blacklist": []
}


def load_settings():
    """Load settings from JSON, creating default if not found."""
    if not SETTINGS_FILE.exists():
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            # Merge with defaults in case of missing keys
            merged = DEFAULT_SETTINGS.copy()
            merged.update(data)
            return merged
    except Exception:
        return DEFAULT_SETTINGS.copy()


def save_settings(settings_dict):
    """Save settings dictionary to JSON."""
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings_dict, f, indent=4)
    except Exception as e:
        print(f"Error saving settings: {e}")


def load_history():
    """Load scan history list."""
    if not HISTORY_FILE.exists():
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save_history(history_list):
    """Save history list to JSON (capped at 200 entries)."""
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(history_list[:200], f, indent=2)
    except Exception as e:
        print(f"Error saving history: {e}")
