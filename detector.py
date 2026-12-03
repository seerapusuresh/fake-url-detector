from difflib import SequenceMatcher
from pathlib import Path
import re
import socket
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

DEFAULT_SAFE_DOMAINS = {
    "google.com",
    "www.google.com",
    "youtube.com",
    "www.youtube.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "npci.org.in",
    "india.gov.in",
}

DEFAULT_BAD_DOMAINS = {
    "free-gift-login-verify.xyz",
    "secure-bank-update-alert.tk",
    "account-suspended-verify.ml",
}

BRAND_BASES = [
    "google",
    "youtube",
    "github",
    "wikipedia",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "instagram",
    "whatsapp",
    "facebook",
    "netflix",
    "onlinesbi",
    "hdfcbank",
    "icicibank",
]

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "password",
    "account",
    "secure",
    "update",
    "confirm",
    "bank",
    "free",
    "prize",
    "winner",
    "kyc",
    "wallet",
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}


def _load_list(file_path: Path) -> set[str]:
    loaded = set()
    if file_path.exists() and file_path.is_file():
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                item = line.strip().lower()
                if not item or item.startswith("#"):
                    continue
                if "://" in item:
                    host = (urlparse(item).hostname or "").strip(".")
                    if host:
                        loaded.add(host)
                    loaded.add(item)
                else:
                    loaded.add(item.strip("/"))
    return loaded


SAFE_LIST = DEFAULT_SAFE_DOMAINS | _load_list(DATA_DIR / "safe_urls.txt")
BAD_LIST = DEFAULT_BAD_DOMAINS | _load_list(DATA_DIR / "bad_urls.txt")


def _get_base_domain_name(hostname: str) -> str:
    parts = [p for p in hostname.split(".") if p]
    if len(parts) >= 2:
        if parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts) >= 3:
            return parts[-3]
        return parts[-2]
    return hostname


def _check_dns(hostname: str) -> tuple[bool, str]:
    if not hostname:
        return False, "Missing domain name"
    try:
        socket.setdefaulttimeout(2.0)
        socket.getaddrinfo(hostname, None)
        return True, "Active (DNS resolved)"
    except socket.gaierror:
        return False, "Does not exist (DNS lookup failed)"
    except TimeoutError:
        return False, "DNS check timed out"
    except OSError:
        return False, "Could not verify domain via DNS"


def analyze_url(url: str) -> dict:
    reasons = []
    score = 0
    raw_input = url.strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_input):
        normalized_url = "https://" + raw_input
    else:
        normalized_url = raw_input

    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or "").lower().strip(".")
    url_lower = normalized_url.lower()

    if not hostname or "." not in hostname:
        return {
            "url": normalized_url,
            "result": "Potentially Malicious",
            "score": 10,
            "dns_status": "Invalid domain format",
            "reasons": ["Entered text does not contain a valid domain name."],
        }

    # 1. Direct check against known bad URLs/domains (supports lakhs of entries in O(1))
    if url_lower in BAD_LIST or hostname in BAD_LIST:
        dns_ok, dns_msg = _check_dns(hostname)
        return {
            "url": normalized_url,
            "result": "Potentially Malicious",
            "score": 9,
            "dns_status": dns_msg if dns_ok else "Unresolved / Inactive",
            "reasons": ["Found directly in the known bad URL/domain list."],
        }

    # 2. Check if the domain actually exists on the internet
    dns_exists, dns_message = _check_dns(hostname)
    if not dns_exists:
        return {
            "url": normalized_url,
            "result": "Non-Existent / Suspicious",
            "score": 8,
            "dns_status": dns_message,
            "reasons": [
                "Domain does not exist or could not be resolved (possible fake, expired, or mistyped URL)."
            ],
        }

    is_known_safe = hostname in SAFE_LIST or hostname.removeprefix("www.") in SAFE_LIST
    base_name = _get_base_domain_name(hostname)

    # 3. Check for modified / lookalike brand domains
    if not is_known_safe:
        for brand in BRAND_BASES:
            if base_name == brand:
                continue
            similarity = SequenceMatcher(None, base_name, brand).ratio()
            if similarity >= 0.78:
                reasons.append(
                    f"Domain '{base_name}' looks like a modified/lookalike version of '{brand}'"
                )
                score += 4
                break
            if len(brand) >= 5 and brand in hostname:
                reasons.append(
                    f"Includes brand name '{brand}' inside a different domain ('{hostname}')"
                )
                score += 3
                break

    # 4. Check for IP address
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        reasons.append("Uses an IP address instead of a domain name")
        score += 3

    # 5. Check @ symbol
    if "@" in normalized_url:
        reasons.append("Contains an @ symbol, which can hide the real destination")
        score += 3

    # 6. Check URL length
    if len(normalized_url) > 100:
        reasons.append("URL is unusually long")
        score += 1

    # 7. Check suspicious keywords (word-level match)
    if not is_known_safe:
        found_keywords = [
            kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", url_lower)
        ]
        if found_keywords:
            reasons.append(
                "Contains suspicious keyword(s): " + ", ".join(found_keywords)
            )
            score += min(len(found_keywords), 3)

    # 8. Check URL shorteners
    if hostname in SHORTENERS:
        reasons.append("Uses a URL shortening service")
        score += 2

    # 9. Check excessive subdomains
    if len(hostname.split(".")) > 4:
        reasons.append("Contains an unusually large number of subdomains")
        score += 2

    if is_known_safe and score == 0:
        score = 0
        result = "Looks Safe"
    else:
        score = min(score, 10)
        if score >= 5:
            result = "Potentially Malicious"
        elif score >= 2:
            result = "Suspicious"
        else:
            result = "Looks Safe"

    return {
        "url": normalized_url,
        "result": result,
        "score": score,
        "dns_status": dns_message,
        "reasons": reasons,
    }
