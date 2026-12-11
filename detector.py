"""
Phishing and Fake URL Detection Engine.
Combines multi-vector heuristic analysis, homoglyph/typosquatting detection,
brand impersonation detection, DNS resolution, and threat intelligence.
"""

import re
import socket
import ssl
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple
import tldextract
import requests

from config import (
    TOP_BRANDS,
    SUSPICIOUS_TLDS,
    TRUSTED_TLDS,
    URL_SHORTENERS,
    PHISHING_KEYWORDS,
    DANGEROUS_EXTENSIONS,
    DEFAULT_WHITELIST,
    DEFAULT_BLACKLIST,
    HOMOGLYPH_REPLACEMENTS,
    CYRILLIC_LOOKALIKES
)

# Comprehensive URL detection regex for extracting links from plain text / SMS / Email
URL_REGEX = re.compile(
    r"(?:https?:\/\/|ftp:\/\/|www\.)[^\s<>\"'’`]+|"
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?::\d+)?(?:\/[^\s<>\"'’`]*)?|"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63})(?::\d+)?(?:\/[^\s<>\"'’`]*)?",
    re.IGNORECASE
)

# IPv4 regex
IPV4_REGEX = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")


def extract_urls(text: str) -> List[str]:
    """Extract all potential URLs from plain text (e.g., email or SMS body)."""
    if not text:
        return []
    matches = URL_REGEX.findall(text.strip())
    # Clean trailing punctuation often caught in SMS/Email like '.', ',', ')'
    cleaned = []
    for m in matches:
        m = m.rstrip(".,;:!?)'\"")
        # Ignore obvious non-URL false positives like 'v1.0' or 'page 1.2'
        if not m or len(m) < 4:
            continue
        if m.startswith("v") and m[1:].replace(".", "").isdigit():
            continue
        if m and m not in cleaned:
            cleaned.append(m)
    return cleaned


def normalize_homoglyphs(text: str) -> str:
    """Normalize unicode and ascii homoglyphs to plain latin characters."""
    result = []
    i = 0
    while i < len(text):
        # Check two-character substitutions like 'rn' -> 'm' or 'vv' -> 'w'
        if i + 1 < len(text):
            pair = text[i:i+2].lower()
            if pair in HOMOGLYPH_REPLACEMENTS:
                result.append(HOMOGLYPH_REPLACEMENTS[pair])
                i += 2
                continue
        ch = text[i]
        lower_ch = ch.lower()
        if ch in CYRILLIC_LOOKALIKES:
            result.append(CYRILLIC_LOOKALIKES[ch])
        elif lower_ch in HOMOGLYPH_REPLACEMENTS:
            result.append(HOMOGLYPH_REPLACEMENTS[lower_ch])
        else:
            result.append(lower_ch)
        i += 1
    return "".join(result)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate the Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


class URLDetector:
    """Core detector that computes phishing threat scores and forensic breakdown."""

    def __init__(self, custom_whitelist=None, custom_blacklist=None):
        self.custom_whitelist = set(custom_whitelist or [])
        self.custom_blacklist = set(custom_blacklist or [])
        self.tld_extractor = tldextract.TLDExtract(cache_dir=False)

    def analyze(self, raw_input: str, resolve_shortener: bool = True) -> Dict[str, Any]:
        """
        Analyze a URL or text containing a URL.
        Returns a rich analysis dictionary with verdict, score, threat level, and breakdown.
        """
        if not raw_input or not raw_input.strip():
            return {
                "url": "",
                "verdict": "INVALID",
                "score": 0,
                "threat_level": "UNKNOWN",
                "badge_color": "#9E9E9E",
                "summary": "No URL provided.",
                "reasons": ["Empty input string."],
                "details": {}
            }

        target_url = raw_input.strip()
        # If user pasted a full SMS/Email message with multiple words, extract the first URL
        extracted = extract_urls(target_url)
        if extracted:
            target_url = extracted[0]

        # Ensure scheme for standard parsing
        has_explicit_scheme = "://" in target_url
        if not has_explicit_scheme:
            full_url = "http://" + target_url
        else:
            full_url = target_url

        try:
            parsed = urllib.parse.urlsplit(full_url)
        except Exception:
            return {
                "url": target_url,
                "verdict": "MALFORMED",
                "score": 85,
                "threat_level": "SUSPICIOUS",
                "badge_color": "#E53935",
                "summary": "Malformed or unparseable URL syntax.",
                "reasons": ["Could not parse URL components."],
                "details": {}
            }

        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        scheme = parsed.scheme.lower()
        port = parsed.port

        extracted_domain = self.tld_extractor(hostname)
        subdomain = extracted_domain.subdomain.lower()
        domain = extracted_domain.domain.lower()
        suffix = extracted_domain.suffix.lower()
        registered_domain = f"{domain}.{suffix}" if suffix else domain

        score = 0
        reasons: List[str] = []
        threat_tags: List[str] = []
        is_whitelisted = False
        is_blacklisted = False

        # --- Vector 1: Whitelist & Blacklist ---
        all_whitelist = set(DEFAULT_WHITELIST).union(self.custom_whitelist)
        all_blacklist = set(DEFAULT_BLACKLIST).union(self.custom_blacklist)

        if registered_domain in all_blacklist or hostname in all_blacklist:
            is_blacklisted = True
            score = 100
            reasons.append("🚨 Known malicious domain identified in global/custom blacklist.")
            threat_tags.append("Blacklisted")

        if registered_domain in all_whitelist or hostname in all_whitelist:
            is_whitelisted = True
            # Even if whitelisted, check if path/query tricks or dangerous file download
            if not any(path.lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS):
                score = 0
                reasons.append(f"✅ Verified trusted domain: '{registered_domain}' is on the safe whitelist.")
                threat_tags.append("Whitelisted")

        # --- Vector 2: IP Address as Hostname ---
        is_ip_host = bool(IPV4_REGEX.match(hostname))
        if is_ip_host:
            score += 45
            reasons.append("🚨 Direct IP address used as hostname instead of a legitimate domain name.")
            threat_tags.append("IP Hostname")

        # --- Vector 3: URL Shortener & Unshortening ---
        is_shortener = registered_domain in URL_SHORTENERS or hostname in URL_SHORTENERS
        unshortened_url = None
        if is_shortener:
            threat_tags.append("URL Shortener")
            score += 20
            reasons.append(f"⚠️ URL shortener service detected ('{registered_domain}'). The true final destination is hidden.")
            if resolve_shortener:
                try:
                    resp = requests.head(
                        full_url,
                        allow_redirects=True,
                        timeout=3.0,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
                    )
                    if resp.url and resp.url != full_url:
                        unshortened_url = resp.url
                        reasons.append(f"🔍 Expanded destination revealed: {unshortened_url}")
                except Exception:
                    pass

        # --- Vector 4: Homoglyph, Punycode & Typosquatting Analysis ---
        # Punycode check (internationalized domain spoofing)
        if hostname.startswith("xn--") or ".xn--" in hostname:
            score += 55
            reasons.append("🚨 Punycode (IDN) detected: Attacker may be disguising non-Latin letters to spoof a known website.")
            threat_tags.append("Punycode / IDN Spoof")

        # Cyrillic lookalike check in hostname
        has_cyrillic = any(ch in CYRILLIC_LOOKALIKES for ch in hostname)
        if has_cyrillic:
            score += 60
            reasons.append("🚨 Unicode homoglyph attack: Domain contains lookalike Cyrillic characters pretending to be Latin.")
            threat_tags.append("Unicode Homoglyph")

        # Typosquatting / Visual Levenshtein distance check against top phished brands
        normalized_dom = normalize_homoglyphs(domain)
        typosquat_detected = False
        target_brand_name = None

        for brand, legitimate_domains in TOP_BRANDS.items():
            # If registered domain is genuinely one of the legitimate brand domains, skip
            if registered_domain in legitimate_domains or hostname in legitimate_domains:
                continue

            # Check normalized match (e.g. g00gle -> google, paypa1 -> paypal)
            if normalized_dom == brand and domain != brand:
                score += 65
                typosquat_detected = True
                target_brand_name = brand
                reasons.append(f"🚨 Typosquatting attack detected: '{domain}' visually mimics trusted brand '{brand.upper()}'.")
                threat_tags.append("Typosquatting")
                break

            # Check edit distance (Levenshtein distance <= 2)
            dist = levenshtein_distance(domain, brand)
            if 0 < dist <= 2 and len(brand) >= 5 and len(domain) >= 4:
                score += 50
                typosquat_detected = True
                target_brand_name = brand
                reasons.append(f"🚨 Suspected brand spoofing: '{domain}' is 1-2 characters off from '{brand.upper()}'.")
                threat_tags.append("Brand Spoofing")
                break

        # --- Vector 5: Brand Impersonation in Subdomain or Path ---
        # Phishers frequently create domains like: paypal.com.security-verify.top or apple.com-account.xyz
        for brand, legitimate_domains in TOP_BRANDS.items():
            if registered_domain in legitimate_domains:
                continue

            # Brand name appears in subdomain
            if brand in subdomain:
                score += 45
                reasons.append(f"🚨 Subdomain deception: Brand '{brand.upper()}' appears in subdomain, but actual registered domain is '{registered_domain}'.")
                threat_tags.append("Subdomain Spoofing")
                break

            # Brand name combined with hyphen in registered domain e.g. netflix-login.com
            if brand in domain and not typosquat_detected:
                score += 40
                reasons.append(f"⚠️ Brand keyword '{brand.upper()}' embedded in unverified domain '{registered_domain}'.")
                threat_tags.append("Brand Keyword")
                break

        # --- Vector 6: Suspicious Top-Level Domains (TLDs) ---
        if suffix in SUSPICIOUS_TLDS:
            score += 25
            reasons.append(f"⚠️ High-risk TLD (.{suffix}): Often utilized by attackers for disposable or low-cost phishing sites.")
            threat_tags.append("Risky TLD")
        elif suffix in TRUSTED_TLDS:
            score = max(0, score - 20)
            reasons.append(f"🛡️ Regulated institutional TLD (.{suffix}) lowers overall risk.")

        # --- Vector 7: Double '@' / Credential Phishing Trick ---
        if "@" in full_url:
            score += 45
            reasons.append("🚨 '@' symbol trick detected: Browsers can misinterpret pre-@ strings as credentials to mask real target.")
            threat_tags.append("Credential Masking")

        # --- Vector 8: Phishing Keywords in Path / Query ---
        combined_path_query = (path + "?" + query).lower()
        found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in combined_path_query or kw in subdomain]
        if found_keywords:
            if not is_whitelisted:
                kw_score = min(35, len(found_keywords) * 12)
                score += kw_score
                reasons.append(f"⚠️ Sensitive phishing trigger keywords found: {', '.join(found_keywords[:5])}.")
                threat_tags.append("Phishing Keywords")

        # --- Vector 9: Dangerous Payload Extensions ---
        for ext in DANGEROUS_EXTENSIONS:
            if path.lower().endswith(ext):
                score += 50
                reasons.append(f"🚨 URL downloads an executable or dangerous file payload ('{ext}'). Potential malware/trojan.")
                threat_tags.append("Malware Payload")
                break

        # --- Vector 10: Deep Subdomains & Excessive Length ---
        subdomain_parts = [p for p in subdomain.split(".") if p]
        if len(subdomain_parts) >= 3:
            score += 20
            reasons.append(f"⚠️ Excessive subdomain hierarchy ({len(subdomain_parts)} levels): Commonly used in domain cloaking.")
            threat_tags.append("Deep Subdomains")

        if len(full_url) > 120:
            score += 15
            reasons.append(f"⚠️ Abnormally long URL ({len(full_url)} chars) with potential obfuscation.")
            threat_tags.append("Long URL")

        # --- Vector 11: Non-standard Ports ---
        if port and port not in (80, 443, 8080):
            score += 25
            reasons.append(f"⚠️ Non-standard network port (:{port}) detected.")
            threat_tags.append("Custom Port")

        # --- Vector 12: Insecure HTTP Protocol on sensitive forms ---
        if scheme == "http" and not is_ip_host:
            if found_keywords or score > 20:
                score += 15
                reasons.append("⚠️ Insecure connection (HTTP): Unencrypted transmission for sensitive keywords.")
                threat_tags.append("Unsecured HTTP")

        # --- Vector 13: Live DNS Resolution & Connectivity Check ---
        dns_resolved = False
        resolved_ip = None
        if hostname and not is_ip_host:
            try:
                resolved_ip = socket.gethostbyname(hostname)
                dns_resolved = True
            except socket.gaierror:
                dns_resolved = False
                if not is_whitelisted:
                    score += 20
                    reasons.append(f"⚠️ Domain '{hostname}' does not resolve to an active DNS IP address (dead or bogus domain).")
                    threat_tags.append("Unresolved DNS")
            except Exception:
                pass

        # Final Score Capping & Normalization
        if is_whitelisted and not is_blacklisted:
            score = 0
        score = min(100, max(0, score))

        # Classify Verdict
        if score >= 65:
            verdict = "FAKE / PHISHING"
            threat_level = "CRITICAL"
            badge_color = "#E53935" # Red
            summary = "🚨 DANGER: This URL exhibits strong indicators of being a fake, phishing, or malicious website. DO NOT open or enter credentials!"
        elif score >= 25:
            verdict = "UNTRUSTED / SUSPICIOUS"
            threat_level = "SUSPICIOUS"
            badge_color = "#FB8C00" # Orange/Amber
            summary = "⚠️ CAUTION: This URL shows suspicious characteristics. Proceed with high caution and verify the sender before clicking."
        else:
            verdict = "TRUSTED / SAFE"
            threat_level = "SAFE"
            badge_color = "#43A047" # Green
            summary = "✅ SAFE: No significant phishing patterns or anomalies detected for this URL."

        if not reasons:
            reasons.append("Standard domain structure and valid format.")

        return {
            "url": target_url,
            "full_url": full_url,
            "verdict": verdict,
            "threat_level": threat_level,
            "score": score,
            "badge_color": badge_color,
            "summary": summary,
            "reasons": reasons,
            "threat_tags": list(set(threat_tags)),
            "details": {
                "scheme": scheme or "N/A",
                "hostname": hostname,
                "registered_domain": registered_domain,
                "subdomain": subdomain or "(none)",
                "tld": suffix or "(none)",
                "path": path or "/",
                "query": query or "(none)",
                "resolved_ip": resolved_ip or ("IP: " + hostname if is_ip_host else "Not Resolved"),
                "is_ip_host": is_ip_host,
                "unshortened_url": unshortened_url,
                "is_whitelisted": is_whitelisted,
                "is_blacklisted": is_blacklisted
            }
        }
