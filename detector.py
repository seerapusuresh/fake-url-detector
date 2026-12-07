import math
import re
import socket
from urllib.parse import urlparse

# Trusted root domains (exact match or direct subdomain only)
TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "github.com", "microsoft.com",
    "apple.com", "amazon.in", "amazon.com", "sbi.co.in", "onlinesbi.sbi",
    "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "phonepe.com",
    "npci.org.in", "gov.in", "nic.in", "wikipedia.org", "linkedin.com",
    "render.com", "pythonanywhere.com"
}

# Brand names commonly spoofed by attackers
SPOOFED_BRANDS = {
    "google", "gmail", "youtube", "paypal", "amazon", "microsoft", "apple",
    "netflix", "instagram", "facebook", "whatsapp", "sbi", "onlinesbi",
    "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "bhim", "upi",
    "irctc", "epfo", "aadhaar", "pan", "parivahan", "echallan"
}

# Harmful / phishing lure keywords
SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification", "update", "kyc", "suspend",
    "suspended", "blocked", "unblock", "unlock", "secure", "security",
    "account", "banking", "wallet", "refund", "cashback", "reward", "bonus",
    "prize", "lottery", "free", "offer", "challan", "fine", "urgent",
    "alert", "confirm", "password", "otp", "pin", "cvv", "download",
    "apk", "exe", "install", "support", "helpdesk", "admin", "webscr"
}

# TLDs heavily abused in phishing & disposable scam sites
HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "online", "site",
    "website", "icu", "buzz", "click", "link", "work", "loan", "win",
    "bid", "stream", "download", "zip", "mov", "rest", "fit", "cam"
}

# Valid standard TLDs (catches fake/unexisting extensions like .abc123 or .fakeurl)
COMMON_VALID_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "in", "co", "io",
    "ai", "app", "dev", "me", "us", "uk", "ca", "au", "de", "jp", "fr",
    "info", "biz", "tech", "store", "cloud", "pro", "live", "news",
    "ac", "nic", "res", "sbi"
} | HIGH_RISK_TLDS


def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy to detect random strings like 'x9k2m8q'."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def has_random_gibberish(label: str) -> bool:
    """Detects random words/characters in domain labels."""
    clean = re.sub(r"[^a-zA-Z0-9]", "", label).lower()
    if len(clean) < 5:
        return False

    # 1. High Shannon entropy on medium/long labels indicates random generation
    if len(clean) >= 7 and calculate_entropy(clean) > 3.65:
        return True

    # 2. Excessive consonant streaks (e.g., 'xqzvtr')
    if re.search(r"[bcdfghjklmnpqrstvwxyz]{5,}", clean):
        return True

    # 3. Heavy alternating letters & digits inside a single word (e.g., 'a1b9x4z')
    digit_count = sum(c.isdigit() for c in clean)
    if digit_count >= 3 and digit_count / len(clean) >= 0.35:
        return True

    return False


def is_ip_address(host: str) -> bool:
    """Checks if hostname is a raw IPv4 or IPv6 address."""
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host):
        return True
    if ":" in host:
        return True
    return False


def check_dns_exists(host: str) -> bool:
    """Checks if the domain resolves via DNS. Returns False if nonexistent."""
    try:
        socket.setdefaulttimeout(2.5)
        socket.getaddrinfo(host, None)
        return True
    except (socket.gaierror, socket.timeout, UnicodeError, OSError):
        return False


def get_registered_domain(host: str) -> str:
    """Extracts root domain (handles two-part TLDs like .co.in, .gov.in)."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "gov", "nic", "ac", "org", "net", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def analyze_url(raw_url: str) -> dict:
    """
    Returns dictionary matching templates/index.html:
    {
        'url': str,
        'result': 'Looks Safe' | 'Suspicious' | 'Likely Fake / Malicious',
        'score': int (0-10),
        'dns_status': str,
        'reasons': list[str]
    }
    """
    reasons = []
    raw_points = 0

    if not raw_url or not isinstance(raw_url, str):
        return {
            "url": str(raw_url),
            "result": "Likely Fake / Malicious",
            "score": 10,
            "dns_status": "Invalid Format",
            "reasons": ["Empty or invalid URL input."]
        }

    url = raw_url.strip()

    # 1. Check for spaces or malformed control characters
    if " " in url:
        return {
            "url": url,
            "result": "Likely Fake / Malicious",
            "score": 10,
            "dns_status": "Invalid Format",
            "reasons": ["Invalid URL format: URLs cannot contain spaces."]
        }

    # 2. Check explicit scheme
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if has_explicit_scheme:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            return {
                "url": url,
                "result": "Likely Fake / Malicious",
                "score": 10,
                "dns_status": "Invalid Scheme",
                "reasons": [f"Unsupported or dangerous URI scheme: '{scheme}://'."]
            }
        parsed_target = url
    else:
        parsed_target = "http://" + url

    try:
        parsed = urlparse(parsed_target)
    except Exception:
        return {
            "url": url,
            "result": "Likely Fake / Malicious",
            "score": 10,
            "dns_status": "Invalid Format",
            "reasons": ["Malformed URL structure that cannot be parsed."]
        }

    # 3. Detect '@' credential/redirect obfuscation (e.g., https://google.com@phishing.com)
    if "@" in parsed.netloc:
        raw_points += 55
        reasons.append("Contains '@' symbol in the domain section (classic URL masking trick).")

    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host:
        return {
            "url": url,
            "result": "Likely Fake / Malicious",
            "score": 10,
            "dns_status": "Does Not Exist",
            "reasons": ["Nonexistent or incomplete domain format (missing valid domain and extension)."]
        }

    # 4. Validate domain label characters & hyphen placement
    labels = host.split(".")
    if any(not lbl or len(lbl) > 63 or not re.match(r"^[a-z0-9-]+$", lbl) or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return {
            "url": url,
            "result": "Likely Fake / Malicious",
            "score": 10,
            "dns_status": "Invalid Format",
            "reasons": ["Malformed domain syntax (illegal characters or misplaced hyphens)."]
        }

    # 5. Raw IP address vs Domain & TLD validation
    if is_ip_address(host):
        raw_points += 55
        dns_status = "Raw IP Address"
        reasons.append("Uses a raw IP address instead of a registered domain name.")
    else:
        tld = labels[-1]
        if tld not in COMMON_VALID_TLDS or tld.isdigit():
            return {
                "url": url,
                "result": "Likely Fake / Malicious",
                "score": 10,
                "dns_status": "Unknown TLD",
                "reasons": [f"Unknown or nonexistent top-level domain (.{tld})."]
            }

        if tld in HIGH_RISK_TLDS:
            raw_points += 25
            reasons.append(f"Uses a high-risk / frequently abused TLD (.{tld}).")

        # 6. Whitelist fast-pass for exact trusted root domains
        root_domain = get_registered_domain(host)
        if root_domain in TRUSTED_DOMAINS and "@" not in parsed.netloc:
            if re.search(r"\.(exe|apk|bat|scr|vbs|ps1)(\?|$)", parsed.path.lower()):
                return {
                    "url": url,
                    "result": "Likely Fake / Malicious",
                    "score": 8,
                    "dns_status": "Active (Trusted Root)",
                    "reasons": ["Points directly to a downloadable executable/installer file."]
                }
            return {
                "url": url,
                "result": "Looks Safe",
                "score": 0,
                "dns_status": "Active & Verified",
                "reasons": []
            }

        # 7. Live DNS existence check
        dns_ok = check_dns_exists(host)
        if not dns_ok:
            raw_points += 65
            dns_status = "Does Not Exist"
            reasons.append("Domain does not exist or fails DNS resolution (unregistered/dead domain).")
        else:
            dns_status = "Active / Resolves"

    root_domain = get_registered_domain(host)

    # 8. Unencrypted HTTP
    if has_explicit_scheme and parsed.scheme == "http":
        raw_points += 15
        reasons.append("Uses unencrypted HTTP instead of HTTPS.")

    # 9. Excessive URL length or deep subdomains
    if len(url) > 75:
        raw_points += 15
        reasons.append(f"Unusually long URL ({len(url)} characters) often used to hide parameters.")

    if len(labels) >= 4 and not is_ip_address(host):
        raw_points += 20
        reasons.append(f"Excessive subdomain depth ({len(labels)} levels).")

    # 10. Multiple hyphens in domain
    if host.count("-") >= 2:
        raw_points += 20
        reasons.append("Multiple hyphens detected in domain name.")

    # 11. Random words / gibberish in the middle of the domain
    domain_body_labels = labels[:-1] if len(labels) > 1 else labels
    for lbl in domain_body_labels:
        if has_random_gibberish(lbl):
            raw_points += 35
            reasons.append(f"Random or high-entropy gibberish string detected in domain ('{lbl}').")
            break

    # 12. Brand spoofing / lookalike check
    for brand in SPOOFED_BRANDS:
        if brand in host and brand not in root_domain.split(".")[0]:
            raw_points += 45
            reasons.append(f"Brand impersonation: '{brand}' appears inside subdomain of '{root_domain}'.")
            break
        elif brand in root_domain and root_domain not in TRUSTED_DOMAINS:
            raw_points += 40
            reasons.append(f"Suspicious lookalike domain referencing '{brand}' ({root_domain}).")
            break

    # 13. Harmful / phishing keywords in domain or path
    full_inspect = f"{host}{parsed.path}?{parsed.query}".lower()
    tokens = set(re.split(r"[^a-z0-9]+", full_inspect))
    matched_keywords = sorted(tokens.intersection(SUSPICIOUS_KEYWORDS))
    if matched_keywords:
        raw_points += min(40, 15 * len(matched_keywords))
        reasons.append(f"Contains suspicious/harmful keywords: {', '.join(matched_keywords)}.")

    # 14. Direct executable payload in URL path
    if re.search(r"\.(exe|apk|bat|cmd|scr|vbs|js|jar|msi|ps1)(\?|$)", parsed.path.lower()):
        raw_points += 45
        reasons.append("URL points directly to a potentially harmful executable/installer file.")

    # 15. URL shorteners
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"}
    if root_domain in shorteners:
        raw_points += 30
        reasons.append("Uses a URL shortener that masks the true destination.")

    # Convert 0-100 points to 0-10 scale for index.html
    score_10 = min(10, max(0, round(raw_points / 10)))

    if score_10 >= 5:
        verdict = "Likely Fake / Malicious"
    elif score_10 >= 2:
        verdict = "Suspicious"
    else:
        verdict = "Looks Safe"

    return {
        "url": url,
        "result": verdict,
        "score": score_10,
        "dns_status": dns_status,
        "reasons": reasons
    }
