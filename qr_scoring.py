#!/usr/bin/env python3
"""
QR URL Safety Scoring Prototype with VirusTotal

Pipeline:
    decode_qr()    -> get URL string (here: pass-through)
    score_url()    -> local heuristic score + band (GREEN/YELLOW/RED)
    api_check()    -> VirusTotal URL reputation
    final_decision()-> final band + user-facing message

Usage:
    python qr_scoring.py <url1> <url2> ...

If no URLs are passed, a built-in sample list is used.

Requires:
    pip install requests

VirusTotal:
    Set your API key in environment variable VT_API_KEY, e.g.:
      export VT_API_KEY="YOUR_KEY"
"""

from urllib.parse import urlparse, parse_qs
import re
import os
import sys
from typing import Dict, Tuple, Literal, Optional

import requests

Band = Literal["GREEN", "YELLOW", "RED", "RED-HARD"]

# ---------- QR Decoding (stub) ----------

def decode_qr(decoded_data: str) -> str:
    """
    In a real system this would take raw QR data and decode it.
    For this prototype, we assume we already receive the decoded URL string.
    """
    return decoded_data.strip()


# ---------- Local Scoring Heuristics ----------

SAFE_TLDS = {".gov", ".edu", ".org"}
RISKY_TLDS = {".xyz", ".ru", ".tk"}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "bitly.com"
}
SUSPICIOUS_KEYWORDS = {"login", "verify", "auth", "update", "secure", "payment"}


def extract_tld(host: str) -> str:
    """Very simple TLD extractor: last dot segment (including the dot)."""
    if not host or "." not in host:
        return ""
    parts = host.lower().rsplit(".", 1)
    return "." + parts[-1]


def is_ip_address(host: str) -> bool:
    """Check if the host looks like an IPv4 address."""
    if not host:
        return False
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    if not re.match(ip_pattern, host):
        return False
    try:
        return all(0 <= int(octet) <= 255 for octet in host.split("."))
    except ValueError:
        return False


def score_url(url: str) -> Tuple[int, str, Dict[str, Dict[str, object]]]:
    """
    Apply local heuristics to compute a risk score (0–100) and a preliminary band.

    Returns:
        risk_score: 0–100
        band: "GREEN", "YELLOW", or "RED" (pre-API)
        breakdown: { signal_name: {"value": x, "delta": y, "reason": str} }
    """
    breakdown: Dict[str, Dict[str, object]] = {}
    risk = 0

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    params_dict = parse_qs(query)

    # --- TLD check ---
    tld = extract_tld(host)
    delta = 0
    reason = "Neutral TLD"
    if tld in SAFE_TLDS:
        delta = -20
        reason = "Common institutional TLD"
    elif tld in RISKY_TLDS:
        delta = +40
        reason = "Known risky TLD"
    breakdown["tld"] = {"value": tld or "(none)", "delta": delta, "reason": reason}
    risk += delta

    # --- IP-only URL flag ---
    ip_flag = is_ip_address(host)
    delta = 0
    reason = "Not an IP address"
    if ip_flag:
        delta = +50
        reason = "Direct IP address often used to evade domain reputation"
    breakdown["ip_only"] = {"value": ip_flag, "delta": delta, "reason": reason}
    risk += delta

    # --- URL shortener presence ---
    is_short = host in URL_SHORTENERS
    delta = 0
    reason = "Domain not recognized as shortener"
    if is_short:
        delta = +40
        reason = "URL shortener hides final destination"
    breakdown["shortener"] = {"value": host or "(none)", "delta": delta, "reason": reason}
    risk += delta

    # --- Excessive URL parameters ---
    num_params = sum(len(v) for v in params_dict.values())
    base_delta = 0
    reason = "No query parameters"
    if query:
        base_delta = 10
        reason = "Has query parameters"
        if num_params > 3 or len(query) > 80:
            base_delta += 10
            reason = "Many/long query parameters"
    breakdown["params"] = {
        "value": {"num_params": num_params, "query_length": len(query)},
        "delta": base_delta,
        "reason": reason,
    }
    risk += base_delta

    # --- HTTPS vs HTTP ---
    delta = 0
    reason = "Secure (HTTPS)"
    if scheme == "https":
        delta = -10
    elif scheme == "http":
        delta = +20
        reason = "Insecure HTTP"
    else:
        delta = +15
        reason = "Unknown or missing scheme"
    breakdown["scheme"] = {"value": scheme or "(none)", "delta": delta, "reason": reason}
    risk += delta

    # --- Suspicious keywords in path/query ---
    combined = (path + "?" + query).lower()
    matched_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in combined]
    delta = 0
    reason = "No suspicious keywords"
    if matched_keywords:
        delta = 25
        reason = f"Contains suspicious keywords: {', '.join(matched_keywords)}"
    breakdown["keywords"] = {
        "value": matched_keywords,
        "delta": delta,
        "reason": reason,
    }
    risk += delta

    # Clamp risk to 0–100
    risk = max(0, min(100, risk))

    # --- Initial band (pre-API) ---
    if risk <= 20:
        band = "GREEN"
    elif risk <= 60:
        band = "YELLOW"
    else:
        band = "RED"

    return risk, band, breakdown


# ---------- VirusTotal Integration ----------

def vt_url_report(url: str, api_key: Optional[str]) -> Optional[dict]:
    """
    Query VirusTotal URL reputation (v3 API).

    Steps:
        1. Encode URL to an ID using /urls (POST).
        2. Retrieve analysis with /analyses/{id} (GET).

    Returns:
        Parsed JSON dict on success, or None on failure / missing key.
    """
    if not api_key:
        return None

    headers = {
        "x-apikey": api_key
    }

    try:
        # Step 1: submit URL for analysis
        submit_resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=10,
        )
        if submit_resp.status_code not in (200, 202):
            return None
        submit_data = submit_resp.json()
        analysis_id = submit_data.get("data", {}).get("id")
        if not analysis_id:
            return None

        # Step 2: fetch analysis result
        analysis_resp = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers,
            timeout=10,
        )
        if analysis_resp.status_code != 200:
            return None

        return analysis_resp.json()

    except requests.RequestException:
        return None


def interpret_vt_result(vt_data: dict) -> Literal["clean", "suspicious", "malicious"]:
    """
    Interpret VirusTotal analysis JSON into a simple label.
    Uses the stats under data.attributes.stats (harmless, malicious, suspicious, etc.).
    """
    try:
        attrs = vt_data["data"]["attributes"]
        stats = attrs.get("stats", {})
    except (KeyError, TypeError):
        return "clean"

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    # Very simple thresholds – can be tuned based on your research
    if malicious >= 2:
        return "malicious"
    if malicious == 1 or suspicious >= 1:
        return "suspicious"

    # If everything is harmless/undetected, we treat as clean
    if harmless > 0 or undetected > 0:
        return "clean"

    return "clean"


# ---------- API Layer Wrapper ----------

def api_check(url: str, local_band: Band, local_score: int) -> Literal["clean", "suspicious", "malicious", "no-api"]:
    """
    Safety API abstraction.
    Currently uses VirusTotal. If VT key is absent or VT fails, returns 'no-api'.

    Returns:
        "clean", "suspicious", "malicious", or "no-api"
    """
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return "no-api"

    vt_data = vt_url_report(url, api_key)
    if vt_data is None:
        return "no-api"

    return interpret_vt_result(vt_data)


# ---------- Final Decision Aggregation ----------

def final_decision(url: str) -> Tuple[Band, int, Dict[str, Dict[str, object]], str]:
    """
    Full pipeline for a single URL:
        decode_qr -> score_url -> api_check (if needed) -> final band + message

    Returns:
        final_band
        score
        breakdown
        user_message
    """
    decoded = decode_qr(url)
    score, local_band, breakdown = score_url(decoded)

    api_result = "not-called"
    final_band: Band = local_band  # type: ignore

    # Only call API on YELLOW/RED
    if local_band in ("YELLOW", "RED"):
        api_result = api_check(decoded, local_band, score)

        if api_result == "malicious":
            final_band = "RED-HARD"
        elif api_result == "suspicious":
            # escalate only if we were at YELLOW; RED stays RED unless malicious
            if local_band == "YELLOW":
                final_band = "RED"
        elif api_result == "no-api":
            # keep local band, but note that no external verdict was available
            pass
        else:
            # 'clean' => we keep local band (you could optionally de-escalate YELLOW)
            pass

    # User-facing messages
    if final_band == "GREEN":
        message = "Proceed"
    elif final_band == "YELLOW":
        message = "Verified, low confidence threat — proceed with notice"
    elif final_band == "RED":
        message = "High threat — blocked unless override"
    else:  # RED-HARD
        message = "Malicious confirmed — logged anonymously"

    breakdown["_meta"] = {
        "local_band": local_band,
        "api_result": api_result,
        "final_band": final_band,
        "score": score,
    }

    return final_band, score, breakdown, message


# ---------- CLI Helpers ----------

def print_result(url: str, band: Band, score: int, breakdown: Dict[str, Dict[str, object]], message: str) -> None:
    print("=" * 80)
    print(f"URL: {url}")
    print("-" * 80)
    print("Score breakdown (signal => delta | reason | value):")
    for key, info in breakdown.items():
        if key == "_meta":
            continue
        delta = info.get("delta")
        reason = info.get("reason")
        value = info.get("value")
        print(f"  {key:10s} -> {delta:+3} | {reason} | value={value}")
    print("-" * 80)
    meta = breakdown.get("_meta", {})
    print(f"Local band: {meta.get('local_band')}")
    print(f"API result: {meta.get('api_result')}")
    print(f"Final band: {band}")
    print(f"Risk score: {score}")
    print("User-facing message:", message)
    print("=" * 80)
    print()


def main():
    if len(sys.argv) > 1:
        urls = sys.argv[1:]
    else:
        # Default sample set (from your spec)
        urls = [
            "https://fiu.edu",
            "http://starbucks-coffee-menu.xyz/menu",
            "https://bit.ly/3kQRtest",
            "http://192.155.1.22/login",
            "http://discord-verify.me/auth",
        ]

    for u in urls:
        band, score, breakdown, msg = final_decision(u)
        print_result(u, band, score, breakdown, msg)


if __name__ == "__main__":
    main()
