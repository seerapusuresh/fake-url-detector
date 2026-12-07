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
    "info", "biz", "tech", "store", "cloud", "pro", "live", "news", "edu",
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

    # 2. Excessive consonant streaks (e.g., 'xqzvtr' has 6 consonants in a row)
    if re.search(r"[bcdfghjklmnpqrstvwxyz]{5,}", clean):
        return True

    # 3. Heavy alternating letters & digits inside a single word (e.g., 'a1b9x4z')
    digit_count = sum(c.isdigit() for c in clean)
    if digit_count >= 3 and digit_count / len(clean) >= 0.35:
        return True

    return False


def is_ip_address(host: str) -> bool:
    """Checks if hostname is a raw IPv4 or IPv6 address."""
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ipv4_pattern, host):
        return True
    if ":" in host:  # IPv6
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
    Analyzes a URL and returns a structured verdict:
    {
        'url': str,
        'status': 'SAFE' | 'SUSPICIOUS' | 'FAKE / MALICIOUS',
        'risk_score': int (0-100),
        'reasons': list[str]
    }
    """
    reasons = []
    score = 0

    if not raw_url or not isinstance(raw_url, str):
        return {
            "url": str(raw_url),
            "status": "FAKE / MALICIOUS",
            "risk_score": 100,
            "reasons": ["Empty or invalid URL input."]
        }

    url = raw_url.strip()

    # Check for whitespace or illegal characters inside URL
    if " " in url:
        return {
            "url": url,
            "status": "FAKE / MALICIOUS",
            "risk_score": 100,
            "reasons": ["Invalid URL format: contains spaces."]
        }

    # Check explicit scheme
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if has_explicit_scheme:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            return {
                "url": url,
                "status": "FAKE / MALICIOUS",
                "risk_score": 100,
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
            "status": "FAKE / MALICIOUS",
            "risk_score": 100,
            "reasons": ["Malformed URL structure that cannot be parsed."]
        }

    # Detect '@' credential/redirect obfuscation (e.g., https://google.com@phishing.com)
    if "@" in parsed.netloc:
        score += 55
        reasons.append("Contains '@' symbol in authority section (classic URL masking trick).")

    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host:
        return {
            "url": url,
            "status": "FAKE / MALICIOUS",
            "risk_score": 100,
            "reasons": ["Invalid or nonexistent domain format (missing valid domain/TLD)."]
        }

    # Validate domain label characters & structure
    labels = host.split(".")
    if any(not lbl or len(lbl) > 63 or not re.match(r"^[a-z0-9-]+$", lbl) or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return {
            "url": url,
            "status": "FAKE / MALICIOUS",
            "risk_score": 100,
            "reasons": ["Malformed domain syntax (invalid characters or misplaced hyphens)."]
        }

    # Check if IP address is used instead of domain
    if is_ip_address(host):
        score += 50
        reasons.append("Uses a raw IP address instead of a registered domain name.")
    else:
        tld = labels[-1]
        if tld not in COMMON_VALID_TLDS or tld.isdigit():
            return {
                "url": url,
                "status": "FAKE / MALICIOUS",
                "risk_score": 100,
                "reasons": [f"Unknown or nonexistent top-level domain (.{tld})."]
            }

        if tld in HIGH_RISK_TLDS:
            score += 25
            reasons.append(f"Uses a high-risk / frequently abused TLD (.{tld}).")

    # Whitelist fast-pass for exact trusted root domains
    root_domain = get_registered_domain(host)
    if root_domain in TRUSTED_DOMAINS and "@" not in parsed.netloc:
        # Still check path for dangerous executable payloads
        if re.search(r"\.(exe|apk|bat|scr|vbs|ps1)$", parsed.path.lower()):
            score += 45
            reasons.append("Trusted domain path points directly to an executable file.")
        else:
            return {
                "url": url,
                "status": "SAFE",
                "risk_score": 0,
                "reasons": [f"Verified trusted domain ({root_domain})."]
            }

    # 1. Live DNS check (catches nonexistent / unregistered domains)
    if not is_ip_address(host):
        dns_ok = check_dns_exists(host)
        if not dns_ok:
            score += 65
            reasons.append("Domain does not exist or fails DNS resolution (unregistered/dead domain).")

    # 2. HTTP without TLS encryption
    if has_explicit_scheme and parsed.scheme == "http":
        score += 15
        reasons.append("Uses unencrypted HTTP instead of HTTPS.")

    # 3. Excessive subdomains (e.g., login.secure.verify.example.com)
    if len(labels) >= 4 and not is_ip_address(host):
        score += 20
        reasons.append(f"Excessive subdomain depth ({len(labels)} levels).")

    # 4. Multiple hyphens in domain (common in generated scam URLs)
    if host.count("-") >= 2:
        score += 20
        reasons.append("Multiple hyphens detected in domain name.")

    # 5. Random gibberish / high-entropy strings in the middle of the domain
    domain_body_labels = labels[:-1] if len(labels) > 1 else labels
    for lbl in domain_body_labels:
        if has_random_gibberish(lbl):
            score += 35
            reasons.append(f"Random or high-entropy gibberish string detected in domain ('{lbl}').")
            break

    # 6. Brand spoofing / typosquatting check
    for brand in SPOOFED_BRANDS:
        if brand in host and brand not in root_domain.split(".")[0]:
            score += 45
            reasons.append(f"Potential brand impersonation: '{brand}' appears in subdomain of '{root_domain}'.")
            break
        elif brand in root_domain and root_domain not in TRUSTED_DOMAINS:
            score += 40
            reasons.append(f"Suspicious lookalike domain referencing '{brand}' ({root_domain}).")
            break

    # 7. Harmful / phishing keywords in domain or URL path
    full_inspect = f"{host}{parsed.path}?{parsed.query}".lower()
    tokens = set(re.split(r"[^a-z0-9]+", full_inspect))
    matched_keywords = sorted(tokens.intersection(SUSPICIOUS_KEYWORDS))
    if matched_keywords:
        kw_points = min(40, 15 * len(matched_keywords))
        score += kw_points
        reasons.append(f"Contains suspicious/harmful keywords: {', '.join(matched_keywords)}.")

    # 8. Direct executable / payload extension in path
    if re.search(r"\.(exe|apk|bat|cmd|scr|vbs|js|jar|msi|ps1)(\?|$)", parsed.path.lower()):
        score += 45
        reasons.append("URL points directly to a potentially harmful executable/installer file.")

    # 9. URL shorteners hiding true destination
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"}
    if root_domain in shorteners:
        score += 30
        reasons.append("Uses a URL shortener that masks the final destination.")

    # Cap score at 100 and classify
    score = min(100, score)

    if score >= 50:
        status = "FAKE / MALICIOUS"
    elif score >= 25:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"
        if not reasons:
            reasons.append("Valid domain format, resolves via DNS, and no malicious patterns detected.")

    return {
        "url": url,
        "status": status,
        "risk_score": score,
        "reasons": reasons
    }
