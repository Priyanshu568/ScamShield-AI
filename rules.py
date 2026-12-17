import re
from urllib.parse import urlparse
from typing import Dict, List

URGENCY_KEYWORDS = [
    r"\burgent\b",
    r"\bimmediately\b",
    r"\bact now\b",
    r"\blast chance\b",
    r"\baccount (will be )?(blocked|suspended|deactivated|frozen)\b",
    r"\bkyc\b.*\b(update|pending|expired)\b",
    r"\bwithin 24 hours\b",
    r"\bexpire[sd]? today\b",
    r"\bverify now\b",
    r"\bfinal warning\b",
    r"\bdisconnect(ed)? tonight\b",
]

FINANCIAL_KEYWORDS = [
    r"\botp\b",
    r"\bpin\b",
    r"\bcvv\b",
    r"\bupi\b",
    r"\bcollect request\b",
    r"\bprocessing fee\b",
    r"\bregistration fee\b",
    r"\bsecurity deposit\b",
    r"\blottery\b",
    r"\bjackpot\b",
    r"\bcashback\b",
    r"\brefund\b",
    r"\btelegram\b.*\b(task|earn|job)\b",
    r"\bwork from home\b.*\b\d{4,}\b",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly",
    "shorturl.at", "ow.ly", "tiny.cc",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".buzz", ".click", ".loan", ".work", ".shop", ".zip", ".info")

BRAND_SPOOF_TARGETS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com",),
    "amazon": ("amazon.in", "amazon.com"),
}


def extract_urls(text: str) -> List[str]:
    """Extract all HTTP/HTTPS and www URLs from text."""
    pattern = r"(https?://[^\s]+|www\.[^\s]+)"
    return re.findall(pattern, text, flags=re.IGNORECASE)


def extract_upi_ids(text: str) -> List[str]:
    """Extract potential UPI IDs (e.g., name@okaxis, user@ybl)."""
    pattern = r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b"
    candidates = re.findall(pattern, text)
    email_domains = {"gmail", "yahoo", "outlook", "hotmail", "proton", "icloud"}
    return [c for c in candidates if c.split("@")[1].lower() not in email_domains]


def check_brand_spoofing(domain: str) -> List[str]:
    """Flag domains that mention trusted brands without matching their official domain."""
    warnings: List[str] = []
    for brand, official_domains in BRAND_SPOOF_TARGETS.items():
        if brand in domain and not any(domain == d or domain.endswith(f".{d}") for d in official_domains):
            warnings.append(f"Possible brand spoofing: `{domain}` imitates `{brand.upper()}`.")
    return warnings


def analyze_heuristics(text: str) -> Dict:
    """Run rule-based scam detection on raw text."""
    flags: List[str] = []
    score = 0
    lower_text = text.lower()

    urgency_hits = sum(1 for p in URGENCY_KEYWORDS if re.search(p, lower_text))
    if urgency_hits:
        score += min(urgency_hits * 12, 30)
        flags.append(f"High-pressure / urgency language detected ({urgency_hits} trigger(s)).")

    fin_hits = sum(1 for p in FINANCIAL_KEYWORDS if re.search(p, lower_text))
    if fin_hits:
        score += min(fin_hits * 15, 40)
        flags.append(f"Sensitive financial, OTP, or suspicious job/fee phrasing ({fin_hits} trigger(s)).")

    urls = extract_urls(text)
    for raw_url in urls:
        normalized = raw_url if raw_url.startswith("http") else f"http://{raw_url}"
        try:
            parsed = urlparse(normalized)
            domain = parsed.netloc.lower().lstrip("www.")
            if domain in URL_SHORTENERS:
                score += 20
                flags.append(f"Shortened URL hides true destination: `{domain}`")
            elif domain.endswith(SUSPICIOUS_TLDS):
                score += 20
                flags.append(f"High-risk top-level domain detected: `{domain}`")
            elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
                score += 25
                flags.append(f"URL uses a raw IP address instead of a domain: `{domain}`")
            spoof_flags = check_brand_spoofing(domain)
            if spoof_flags:
                score += 25
                flags.extend(spoof_flags)
        except Exception:
            continue

    upi_ids = extract_upi_ids(text)
    if upi_ids:
        score += 10
        flags.append(f"UPI handle(s) found: {', '.join(upi_ids)}")

    letters = [c for c in text if c.isalpha()]
    if len(letters) > 20:
        upper_ratio = sum(1 for c in letters if c.isupper()) / len(letters)
        if upper_ratio > 0.45:
            score += 10
            flags.append("Aggressive ALL-CAPS formatting typical of spam/scam forwards.")

    score = min(score, 100)
    return {
        "heuristic_score": score,
        "heuristic_flags": flags,
        "urls_found": urls,
        "upi_found": upi_ids,
    }
