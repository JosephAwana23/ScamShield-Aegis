"""ScamShield-Aegis URL Phishing & Malicious Link Scanner.

Pure Python standard library only (uses optional certifi CA bundle if installed).
Never auto-opens, renders, or executes scanned URLs.
"""

from __future__ import annotations

import base64
import copy
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


# High-trust brands commonly impersonated in phishing & job scams
PROTECTED_BRANDS: Dict[str, List[str]] = {
    "paypal": ["paypal.com", "paypalobjects.com"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "googleapis.com", "youtube.com"],
    "amazon": ["amazon.com", "aws.amazon.com", "primevideo.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"],
    "citibank": ["citi.com", "citibank.com"],
    "capitalone": ["capitalone.com"],
    "usps": ["usps.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "dhl": ["dhl.com"],
    "irs": ["irs.gov"],
    "ssa": ["ssa.gov"],
    "linkedin": ["linkedin.com"],
    "indeed": ["indeed.com"],
    "netflix": ["netflix.com"],
    "zelle": ["zellepay.com"],
    "cashapp": ["cash.app", "cashapp.com"],
    "venmo": ["venmo.com"],
    "coinbase": ["coinbase.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "discord": ["discord.com", "discord.gg"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "walmart": ["walmart.com"],
    "target": ["target.com"],
    "costco": ["costco.com"],
    "adobe": ["adobe.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "dropbox": ["dropbox.com"],
}

# TLDs frequently abused in phishing, scam campaigns, and fake downloads
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq",
    "work", "support", "rest", "shop", "buzz", "country", "stream", "download",
    "xin", "kim", "men", "loan", "win", "bid", "trade", "review", "party",
    "racing", "accountant", "faith", "date", "science", "cricket", "vip",
    "icu", "sbs", "cfd", "hair", "quest", "cam", "bond", "cyou", "live",
}

# Common URL shorteners that obscure the real destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "rebrand.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "goo.gl", "buff.ly", "tiny.cc",
    "v.gd", "bl.ink", "lnkd.in", "soo.gd", "shorte.st", "t.ly",
}

# Path / query keywords often used in credential-harvesting lures
MISLEADING_PATH_KEYWORDS = {
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "secure", "security", "update", "billing", "payroll", "refund",
    "suspended", "suspend", "unlock", "wallet", "reset", "kyc", "otp",
    "confirm", "account", "password", "auth", "webscr", "recover",
    "claim", "bonus", "interview", "onboarding", "direct-deposit",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".msi", ".msp", ".apk", ".iso", ".img", ".dmg", ".jar",
    ".pif", ".com", ".lnk", ".reg", ".wsf",
}

# Cyrillic & Greek lookalikes mapped to ASCII skeleton equivalents
CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0410": "A",  # Cyrillic a
    "\u0435": "e", "\u0415": "E",  # Cyrillic e
    "\u043e": "o", "\u041e": "O",  # Cyrillic o
    "\u0440": "p", "\u0420": "P",  # Cyrillic r -> p
    "\u0441": "c", "\u0421": "C",  # Cyrillic s -> c
    "\u0443": "y", "\u0423": "Y",  # Cyrillic u -> y
    "\u0445": "x", "\u0425": "X",  # Cyrillic kh -> x
    "\u0456": "i", "\u0406": "I",  # Cyrillic i
    "\u0455": "s", "\u0405": "S",  # Cyrillic dze -> s
    "\u043c": "m", "\u041c": "M",  # Cyrillic m
    "\u0442": "t", "\u0422": "T",  # Cyrillic t
    "\u0432": "b", "\u0412": "B",  # Cyrillic ve -> b
    "\u043d": "h", "\u041d": "H",  # Cyrillic en -> h
    "\u03b1": "a", "\u0391": "A",  # Greek alpha
    "\u03b5": "e", "\u0395": "E",  # Greek epsilon
    "\u03bf": "o", "\u039f": "O",  # Greek omicron
    "\u03c1": "p", "\u03a1": "P",  # Greek rho
    "\u03b9": "i", "\u0399": "I",  # Greek iota
    "\u03ba": "k", "\u039a": "K",  # Greek kappa
    "\u03bd": "v",                 # Greek nu
    "\u03c4": "t", "\u03a4": "T",  # Greek tau
    "\u03c7": "x", "\u03a7": "X",  # Greek chi
    "\u0392": "B", "\u0397": "H", "\u039c": "M", "\u039d": "N", "\u03a5": "Y", "\u0396": "Z",
})

# Common leetspeak / visual digit substitutions in typosquats
SKELETON_DIGITS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})

_SINGLE_URL_RE = re.compile(
    r"^(?:(?:hxxps?|https?|h\*\*ps?)://\S+"
    r"|www\.\S+"
    r"|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d{1,5})?(?:/\S*)?"
    r"|(?:[a-zA-Z0-9-]+\[\.\])+[a-zA-Z]{2,}(?::\d{1,5})?(?:/\S*)?"
    r"|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/\S*)?)$",
    flags=re.IGNORECASE,
)

# Thread-safe in-memory TTL cache for passive live enrichment (preserves API quotas)
LIVE_CACHE_TTL_SECONDS = 600.0
_LIVE_CACHE_MAX_ENTRIES = 256
_LIVE_CACHE: Dict[Tuple[object, ...], Tuple[float, Dict[str, object]]] = {}
_LIVE_CACHE_LOCK = threading.Lock()


def clear_live_cache() -> None:
    """Clear the in-memory live URL enrichment cache."""
    with _LIVE_CACHE_LOCK:
        _LIVE_CACHE.clear()


def looks_like_single_url(text: str) -> bool:
    """Return True if input is a single standalone URL or bare domain."""
    s = (text or "").strip()
    if not s or "\n" in s or " " in s or ("@" in s and not s.lower().startswith(("http", "hxxp", "h**p"))):
        return False
    return bool(_SINGLE_URL_RE.match(s))


def defang_url(url: str) -> str:
    """Safely defang a URL so it cannot be accidentally clicked (idempotent)."""
    if not url:
        return ""
    s = refang_url(url)
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    parsed = re.match(r"^(hxxps?://)([^/?#]+)(.*)$", s, flags=re.IGNORECASE)
    if parsed:
        scheme, host, rest = parsed.groups()
        return f"{scheme}{host.replace('.', '[.]')}{rest}"
    return s.replace(".", "[.]")


def refang_url(url: str) -> str:
    """Restore a defanged URL for safe offline/passive parsing (never opened)."""
    if not url:
        return ""
    s = url.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = re.sub(r"^h\*\*ps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^h\*\*p://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("(dot)", ".")
    s = s.replace("[:]", ":").replace("[@]", "@").replace("hXXp", "http")
    return s


def _levenshtein(a: str, b: str) -> int:
    """Pure-Python Levenshtein edit distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_skeleton(label: str) -> str:
    """Map confusable Unicode characters and leetspeak digits to an ASCII skeleton."""
    s = label.lower().translate(CONFUSABLE_MAP).translate(SKELETON_DIGITS)
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return re.sub(r"[^a-z]", "", s)


def extract_registrable_domain(host: str) -> str:
    """Approximate registrable domain without needing external PSL libraries."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    two_part = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.mx"}
    last_two = ".".join(parts[-2:])
    if last_two in two_part and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


_extract_registrable_domain = extract_registrable_domain


def _is_ip_host(host: str) -> Tuple[bool, str]:
    """Check if host is a literal IPv4, IPv6, or obfuscated integer/hex IP."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True, cleaned
    except ValueError:
        pass
    if re.fullmatch(r"\d+", cleaned):
        return True, cleaned
    if re.fullmatch(r"0x[0-9a-fA-F]+(\.0x[0-9a-fA-F]+){0,3}", cleaned):
        return True, cleaned
    return False, ""


def _classify_redirect_host(host: str) -> Optional[str]:
    """Guard redirect tracer against SSRF to private/loopback IPs or DNS sinkholes."""
    cleaned = host.strip("[]").lower().rstrip(".")
    if not cleaned:
        return "private_or_local_redirect"
    if cleaned in ("localhost", "localhost.localdomain") or cleaned.endswith((".local", ".internal", ".localhost")):
        return "private_or_local_redirect"

    def _check_ip(ip_str: str) -> Optional[str]:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        if ip_obj.is_unspecified:
            return "sinkholed_zero_ip"
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            return "private_or_local_redirect"
        return None

    direct = _check_ip(cleaned)
    if direct:
        return direct
    try:
        infos = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
        for item in infos:
            verdict = _check_ip(item[4][0])
            if verdict:
                return verdict
    except OSError:
        pass
    return None


def _decode_punycode_host(host: str) -> Tuple[bool, str]:
    """Detect xn-- labels and return decoded Unicode representation."""
    labels = host.split(".")
    has_puny = any(lbl.lower().startswith("xn--") for lbl in labels)
    if not has_puny:
        return False, host
    try:
        decoded = host.encode("ascii").decode("idna")
        return True, decoded
    except Exception:
        return True, host


@dataclass
class URLScanResult:
    original_url: str
    refanged_url: str
    defanged_url: str
    score: int
    verdict: str  # "Low Risk" | "Caution" | "High Risk"
    host: str = ""
    registrable_domain: str = ""
    scheme: str = ""
    port: Optional[int] = None
    reasons: List[str] = field(default_factory=list)
    technical_flags: List[str] = field(default_factory=list)
    live_enrichment: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "original_url": self.original_url,
            "defanged_url": self.defanged_url,
            "score": self.score,
            "verdict": self.verdict,
            "host": self.host,
            "registrable_domain": self.registrable_domain,
            "scheme": self.scheme,
            "port": self.port,
            "reasons": self.reasons,
            "technical_flags": self.technical_flags,
            "live_enrichment": self.live_enrichment,
        }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following so we can inspect each hop safely."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get_ssl_context() -> ssl.SSLContext:
    """Load OS root certificates plus certifi's CA bundle if available."""
    ctx = ssl.create_default_context()
    try:
        import certifi  # Pure Python + text .pem bundle
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    return ctx


def _check_tls_metadata(host: str, port: int, ctx: ssl.SSLContext, timeout: float = 5.0) -> Dict[str, object]:
    """Inspect TLS certificate metadata and classify verification errors."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                return {
                    "tls_cert": {
                        "common_name": subject.get("commonName", ""),
                        "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
                        "not_after": not_after,
                        "days_remaining": days_left,
                    }
                }
    except ssl.SSLCertVerificationError as exc:
        return {"tls_error": str(exc), "tls_error_kind": "cert_verification_failed"}
    except ssl.SSLError as exc:
        return {"tls_error": str(exc), "tls_error_kind": "ssl_handshake_failed"}
    except Exception as exc:
        return {"tls_error": str(exc), "tls_error_kind": "connection_failed"}


def _lookup_rdap_domain_age(domain: str, ctx: ssl.SSLContext, timeout: float = 5.0) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
    """Query public RDAP bootstrap (no API key) to determine domain registration age."""
    if not domain or "." not in domain:
        return None, None
    is_ip, _ = _is_ip_host(domain)
    if is_ip:
        return None, None

    url = f"https://rdap.org/domain/{urllib.parse.quote(domain, safe='')}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "ScamShield-Aegis/1.2 (Passive RDAP Inspector)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return None, str(exc)

    reg_dt: Optional[datetime] = None
    for ev in data.get("events", []):
        action = str(ev.get("eventAction", "")).lower()
        raw_date = str(ev.get("eventDate", "")).strip()
        if action in ("registration", "registered") and raw_date:
            try:
                parsed_dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                reg_dt = parsed_dt
                break
            except ValueError:
                continue

    if reg_dt is None:
        return None, "registration date unavailable in RDAP response"

    registrar = ""
    for ent in data.get("entities", []):
        roles = [str(r).lower() for r in ent.get("roles", [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                        registrar = str(prop[3]).strip()
                        break
        if registrar:
            break

    age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
    info: Dict[str, object] = {
        "domain": domain,
        "registered_utc": reg_dt.strftime("%Y-%m-%d"),
        "age_days": age_days,
    }
    if registrar:
        info["registrar"] = registrar
    return info, None


def _run_dns_and_abuseipdb(
    host: str, port: int, abuse_key: str, ctx: ssl.SSLContext, timeout: float
) -> Dict[str, object]:
    """Resolve host IPs and immediately query AbuseIPDB if configured."""
    out: Dict[str, object] = {}
    if not host:
        return out
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos})
        out["dns_resolved_ips"] = ips[:5]
    except socket.gaierror as exc:
        out["dns_error"] = str(exc)
        return out

    if abuse_key and ips:
        target_ip = next((ip for ip in ips if ":" not in ip), ips[0])
        try:
            qs = urllib.parse.urlencode({"ipAddress": target_ip, "maxAgeInDays": "90"})
            req = urllib.request.Request(
                f"https://api.abuseipdb.com/api/v2/check?{qs}",
                headers={"Key": abuse_key, "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8")).get("data", {})
                out["abuseipdb"] = {
                    "ip": target_ip,
                    "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                    "total_reports": data.get("totalReports", 0),
                    "country": data.get("countryCode", ""),
                }
        except Exception as exc:
            out["abuseipdb_error"] = str(exc)
    return out


def _trace_redirects(url: str, ctx: ssl.SSLContext, timeout: float) -> Dict[str, object]:
    """Safe HEAD redirect-chain tracer (max 5 hops, SSRF-guarded, never executes scripts)."""
    out: Dict[str, object] = {}
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    current = url
    hops: List[Dict[str, object]] = []
    raw_hops: List[str] = []
    for _ in range(5):
        raw_hops.append(current)
        req = urllib.request.Request(
            current,
            method="HEAD",
            headers={"User-Agent": "ScamShield-Aegis/1.2 (Passive Link Inspector)"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                hops.append({"url": defang_url(current), "status": resp.status})
                break
        except urllib.error.HTTPError as exc:
            loc = exc.headers.get("Location") if exc.headers else None
            hops.append({"url": defang_url(current), "status": exc.code})
            if exc.code in (301, 302, 303, 307, 308) and loc:
                next_url = urllib.parse.urljoin(current, loc)
                next_parsed = urllib.parse.urlsplit(next_url)
                next_scheme = next_parsed.scheme.lower()
                next_host = next_parsed.hostname or ""
                if next_scheme not in ("http", "https"):
                    hops.append({"url": defang_url(next_url), "blocked_reason": "non_http_redirect"})
                    break
                host_block = _classify_redirect_host(next_host)
                if host_block:
                    hops.append({"url": defang_url(next_url), "blocked_reason": host_block})
                    break
                current = next_url
                continue
            break
        except urllib.error.URLError as exc:
            hops.append({"url": defang_url(current), "error": str(exc)})
            reason = getattr(exc, "reason", None)
            if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
                out["_redirect_tls_error"] = str(reason or exc)
                out["_redirect_tls_error_kind"] = "cert_verification_failed"
            elif isinstance(reason, ssl.SSLError):
                out["_redirect_tls_error"] = str(reason)
                out["_redirect_tls_error_kind"] = "ssl_handshake_failed"
            break
        except Exception as exc:
            hops.append({"url": defang_url(current), "error": str(exc)})
            break

    if hops:
        out["redirect_chain"] = hops
    if len(raw_hops) >= 2:
        final_raw = raw_hops[-1]
        out["final_destination"] = defang_url(final_raw)
        out["_final_destination_raw"] = final_raw
    return out


def _query_virustotal(url: str, host: str, vt_key: str, ctx: ssl.SSLContext, timeout: float) -> Dict[str, object]:
    """Query VirusTotal v3 URL endpoint with domain/IP fallback on 404."""
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": vt_key},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "virustotal": {
                        "scope": "exact_url",
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                    }
                }
        except urllib.error.HTTPError as exc:
            if exc.code != 404 or not host:
                raise
            is_ip, ip_val = _is_ip_host(host)
            if is_ip:
                fallback_url = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip_val, safe='')}"
                fallback_scope = f"ip_fallback:{ip_val}"
            else:
                fallback_url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(host, safe='')}"
                fallback_scope = f"domain_fallback:{host}"
            fb_req = urllib.request.Request(fallback_url, headers={"x-apikey": vt_key})
            try:
                with urllib.request.urlopen(fb_req, timeout=timeout, context=ctx) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    return {
                        "virustotal": {
                            "scope": fallback_scope,
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                        }
                    }
            except urllib.error.HTTPError as fb_exc:
                if fb_exc.code == 404:
                    return {
                        "virustotal": {
                            "scope": "not_in_database",
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                        }
                    }
                raise
    except Exception as exc:
        return {"virustotal_error": str(exc)}


def _query_google_safe_browsing(url: str, gsb_key: str, ctx: ssl.SSLContext, timeout: float) -> Dict[str, object]:
    """Query Google Safe Browsing v4 threatMatches endpoint."""
    try:
        payload = json.dumps({
            "client": {"clientId": "scamshield-aegis", "clientVersion": "1.2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }).encode("utf-8")
        req = urllib.request.Request(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"google_safe_browsing_matches": len(data.get("matches", []))}
    except Exception as exc:
        return {"google_safe_browsing_error": str(exc)}


def _query_urlhaus(url: str, urlhaus_key: str, ctx: ssl.SSLContext, timeout: float) -> Dict[str, object]:
    """Query URLhaus v1 URL lookup endpoint."""
    try:
        body = urllib.parse.urlencode({"url": url}).encode("utf-8")
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data=body,
            headers={"Auth-Key": urlhaus_key, "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"urlhaus_status": data.get("query_status", "unknown")}
    except Exception as exc:
        return {"urlhaus_error": str(exc)}


def _passive_live_enrich(url: str, timeout: float = 5.0, use_cache: bool = True) -> Dict[str, object]:
    """Opt-in parallel passive enrichment with TTL caching (no script execution)."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    reg_domain = extract_registrable_domain(host) if host else ""

    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    urlhaus_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    cache_key = (url, bool(vt_key), bool(gsb_key), bool(urlhaus_key), bool(abuse_key))
    now = time.monotonic()
    if use_cache:
        with _LIVE_CACHE_LOCK:
            cached = _LIVE_CACHE.get(cache_key)
            if cached is not None:
                expires_at, stored = cached
                if now < expires_at:
                    result_copy = copy.deepcopy(stored)
                    result_copy["cache_hit"] = True
                    return result_copy
                _LIVE_CACHE.pop(cache_key, None)

    ctx = _get_ssl_context()
    enrichment: Dict[str, object] = {}

    with ThreadPoolExecutor(max_workers=7) as pool:
        f_dns_abuse = pool.submit(_run_dns_and_abuseipdb, host, port, abuse_key, ctx, timeout) if host else None
        f_tls = pool.submit(_check_tls_metadata, host, port, ctx, timeout) if (parsed.scheme.lower() == "https" and host) else None
        f_redirects = pool.submit(_trace_redirects, url, ctx, timeout)
        f_rdap = pool.submit(_lookup_rdap_domain_age, reg_domain, ctx, timeout) if reg_domain else None
        f_vt = pool.submit(_query_virustotal, url, host, vt_key, ctx, timeout) if vt_key else None
        f_gsb = pool.submit(_query_google_safe_browsing, url, gsb_key, ctx, timeout) if gsb_key else None
        f_urlhaus = pool.submit(_query_urlhaus, url, urlhaus_key, ctx, timeout) if urlhaus_key else None

        dns_abuse_res = f_dns_abuse.result() if f_dns_abuse else {}
        tls_res = f_tls.result() if f_tls else {}
        redir_res = f_redirects.result()
        rdap_pair = f_rdap.result() if f_rdap else (None, None)
        vt_res = f_vt.result() if f_vt else {}
        gsb_res = f_gsb.result() if f_gsb else {}
        urlhaus_res = f_urlhaus.result() if f_urlhaus else {}

    # Deterministic merge order for clean output
    if "dns_resolved_ips" in dns_abuse_res:
        enrichment["dns_resolved_ips"] = dns_abuse_res["dns_resolved_ips"]
    elif "dns_error" in dns_abuse_res:
        enrichment["dns_error"] = dns_abuse_res["dns_error"]

    if tls_res:
        enrichment.update(tls_res)

    redir_tls_err = redir_res.pop("_redirect_tls_error", None)
    redir_tls_kind = redir_res.pop("_redirect_tls_error_kind", None)
    if redir_tls_kind == "cert_verification_failed":
        enrichment["tls_error"] = redir_tls_err
        enrichment["tls_error_kind"] = "cert_verification_failed"
    elif redir_tls_kind == "ssl_handshake_failed" and enrichment.get("tls_error_kind") != "cert_verification_failed":
        if "tls_cert" not in enrichment:
            enrichment["tls_error"] = redir_tls_err
            enrichment["tls_error_kind"] = "ssl_handshake_failed"

    enrichment.update(redir_res)

    # If an http:// bare domain upgraded to https://, inspect TLS on the final HTTPS hop
    final_raw = enrichment.get("_final_destination_raw")
    if isinstance(final_raw, str) and "tls_cert" not in enrichment and "tls_error" not in enrichment:
        final_parsed = urllib.parse.urlsplit(final_raw)
        if final_parsed.scheme.lower() == "https" and final_parsed.hostname:
            final_port = final_parsed.port or 443
            enrichment.update(_check_tls_metadata(final_parsed.hostname, final_port, ctx, timeout=timeout))

    rdap_info, rdap_err = rdap_pair
    if rdap_info:
        enrichment["rdap_domain_age"] = rdap_info
    elif rdap_err:
        enrichment["rdap_error"] = rdap_err

    enrichment.update(vt_res)
    enrichment.update(gsb_res)
    enrichment.update(urlhaus_res)

    if "abuseipdb" in dns_abuse_res:
        enrichment["abuseipdb"] = dns_abuse_res["abuseipdb"]
    elif "abuseipdb_error" in dns_abuse_res:
        enrichment["abuseipdb_error"] = dns_abuse_res["abuseipdb_error"]

    if use_cache:
        with _LIVE_CACHE_LOCK:
            if len(_LIVE_CACHE) >= _LIVE_CACHE_MAX_ENTRIES:
                oldest_key = min(_LIVE_CACHE, key=lambda k: _LIVE_CACHE[k][0])
                _LIVE_CACHE.pop(oldest_key, None)
            _LIVE_CACHE[cache_key] = (time.monotonic() + LIVE_CACHE_TTL_SECONDS, copy.deepcopy(enrichment))

    return enrichment


def scan_url(raw_url: str, enable_live: bool = False) -> URLScanResult:
    """Analyze a URL using offline phishing heuristics (plus optional live enrichment)."""
    refanged = refang_url(raw_url)
    candidate = refanged
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "http://" + candidate

    parsed = urllib.parse.urlsplit(candidate)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    port = parsed.port

    defanged = defang_url(candidate)
    score = 0
    reasons: List[str] = []
    tech_flags: List[str] = []

    if not host:
        return URLScanResult(
            original_url=raw_url,
            refanged_url=candidate,
            defanged_url=defanged,
            score=40,
            verdict="Caution",
            scheme=scheme,
            reasons=["This link looks malformed or is missing a valid website address."],
            technical_flags=["MALFORMED_URL"],
        )

    reg_domain = extract_registrable_domain(host)

    # 1. Credential / '@' userinfo trick
    if "@" in parsed.netloc:
        score += 35
        reasons.append(
            "This link uses an '@' symbol to disguise the real destination. "
            "Your browser ignores everything before '@'."
        )
        tech_flags.append("USERINFO_AT_TRICK")

    # 2. Raw IP address host
    is_ip, ip_val = _is_ip_host(host)
    if is_ip:
        score += 35
        reasons.append(
            f"This link points directly to a raw IP address ({ip_val}) instead of a normal company name. "
            "Legitimate banks and employers rarely send IP-based links."
        )
        tech_flags.append("RAW_IP_HOST")

    # 3. Punycode / IDN homograph checks
    is_puny, decoded_host = _decode_punycode_host(host)
    non_ascii_host = any(ord(ch) > 127 for ch in host)
    if is_puny or non_ascii_host:
        score += 35
        reasons.append(
            "This link uses special international characters (punycode/lookalike letters) "
            f"that can impersonate a trusted website (looks like: {decoded_host})."
        )
        tech_flags.append("PUNYCODE_IDN_HOMOGRAPH")

    # 4. Non-HTTPS & odd ports
    has_explicit_http = bool(re.match(r"^http://", refanged, flags=re.IGNORECASE))
    if has_explicit_http:
        score += 12
        reasons.append("This link uses an unencrypted connection (http:// instead of https://).")
        tech_flags.append("INSECURE_HTTP")
    if port is not None and port not in (80, 443):
        score += 20
        reasons.append(f"This link uses an unusual network port (:{port}), which is uncommon for normal websites.")
        tech_flags.append(f"ODD_PORT:{port}")

    # 5. Suspicious TLD
    tld = reg_domain.split(".")[-1] if "." in reg_domain else ""
    if tld in SUSPICIOUS_TLDS and not is_ip:
        score += 18
        reasons.append(f"This website ends in '.{tld}', a web ending frequently abused by scam sites.")
        tech_flags.append(f"SUSPICIOUS_TLD:.{tld}")

    # 6. URL Shortener
    if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        score += 22
        reasons.append(
            f"This link uses a URL shortener ({reg_domain}) that hides where the link really goes."
        )
        tech_flags.append("URL_SHORTENER")

    # 7. Excessive subdomains
    labels = [p for p in host.split(".") if p]
    if len(labels) >= 5 and not is_ip:
        score += 16
        reasons.append("This link has an unusually large number of subdomains, a common tactic to hide the real site name.")
        tech_flags.append(f"EXCESSIVE_SUBDOMAINS:{len(labels)}")

    # 8. Brand impersonation / typosquatting / skeleton match
    if not is_ip:
        reg_left = reg_domain.split(".")[0]
        reg_skel = _normalize_skeleton(reg_left)
        decoded_reg = extract_registrable_domain(decoded_host)
        decoded_left = decoded_reg.split(".")[0]
        decoded_skel = _normalize_skeleton(decoded_left)
        subdomains = ".".join(labels[:-2]) if len(labels) > 2 else ""

        brand_flagged = False
        for brand, official_domains in PROTECTED_BRANDS.items():
            if reg_domain in official_domains:
                break
            if brand in subdomains.lower() and reg_domain not in official_domains:
                score += 35
                reasons.append(
                    f"This link puts '{brand}' in the front part of the address to look trustworthy, "
                    f"but the actual website belongs to '{reg_domain}'."
                )
                tech_flags.append(f"BRAND_SUBDOMAIN_SPOOF:{brand}")
                brand_flagged = True
                break
            if (brand in reg_left or brand in reg_skel) and reg_left != brand and reg_domain not in official_domains:
                score += 32
                reasons.append(
                    f"This website address includes '{brand}', but it is NOT an official {brand} domain ({reg_domain})."
                )
                tech_flags.append(f"BRAND_COMBO_LOOKALIKE:{brand}")
                brand_flagged = True
                break
            dist = _levenshtein(reg_skel, brand)
            decoded_dist = _levenshtein(decoded_skel, brand)
            if (len(brand) >= 4 and (dist == 1 or decoded_dist == 1)) or (
                (reg_skel == brand or decoded_skel == brand) and reg_domain not in official_domains
            ):
                score += 38
                reasons.append(
                    f"This link looks like a lookalike spelling of '{brand}' ({reg_domain}), "
                    "which is a classic phishing trick."
                )
                tech_flags.append(f"TYPOSQUAT_LOOKALIKE:{brand}")
                brand_flagged = True
                break
        if not brand_flagged and reg_left.count("-") >= 2:
            score += 12
            reasons.append("The website name uses multiple hyphens, which is common on disposable scam domains.")
            tech_flags.append("MULTI_HYPHEN_DOMAIN")

    # 9. Misleading path / query keywords
    combined_path = f"{path}?{query}".lower()
    matched_kw = [
        kw for kw in sorted(MISLEADING_PATH_KEYWORDS)
        if re.search(rf"(?<![a-z]){re.escape(kw)}(?![a-z])", combined_path)
    ]
    if matched_kw:
        is_official = any(reg_domain in domains for domains in PROTECTED_BRANDS.values())
        if not is_official:
            pts = min(22, 8 + 4 * len(matched_kw))
            score += pts
            shown = ", ".join(matched_kw[:4])
            reasons.append(f"The link path contains action words often used in phishing lures ({shown}).")
            tech_flags.append(f"PATH_KEYWORDS:{','.join(matched_kw[:5])}")

    # 10. Double extension or risky file download
    lower_path = path.lower()
    if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|zip)\.(exe|scr|bat|ps1|vbs|js|hta|msi|apk|lnk)$", lower_path):
        score += 50
        reasons.append("This link points to a disguised file download with a double extension (often malware).")
        tech_flags.append("DOUBLE_EXTENSION_DOWNLOAD")
    else:
        for ext in RISKY_EXTENSIONS:
            if lower_path.endswith(ext):
                score += 28
                reasons.append(f"This link points directly to a potentially risky download ({ext} file).")
                tech_flags.append(f"RISKY_EXTENSION:{ext}")
                break

    # 11. Excessively long URL
    if len(candidate) > 120:
        score += 8
        reasons.append("This link is unusually long, which can make it harder to see the real destination.")
        tech_flags.append("LONG_URL")

    # Optional live passive enrichment
    live_data: Dict[str, object] = {}
    if enable_live and host:
        live_data = dict(_passive_live_enrich(candidate))

        # Pop internal raw redirect URL so only defanged URLs stay in live_enrichment
        final_raw = live_data.pop("_final_destination_raw", None)

        # Threat intelligence hits
        vt = live_data.get("virustotal")
        if isinstance(vt, dict):
            mal_count = int(vt.get("malicious", 0) or 0)
            susp_count = int(vt.get("suspicious", 0) or 0)
            if mal_count >= 3:
                score += 65
                reasons.append(f"VirusTotal threat intelligence flagged this link ({mal_count} malicious detections).")
                tech_flags.append("VT_MALICIOUS")
            elif mal_count > 0:
                score += 35
                reasons.append(f"VirusTotal threat intelligence flagged this link ({mal_count} malicious detection(s)).")
                tech_flags.append("VT_MALICIOUS")
            elif susp_count >= 2:
                score += 18
                reasons.append(f"VirusTotal flagged this link as suspicious ({susp_count} engines).")
                tech_flags.append("VT_SUSPICIOUS")

        if live_data.get("google_safe_browsing_matches", 0):
            score += 50
            reasons.append("Google Safe Browsing flagged this link as unsafe.")
            tech_flags.append("GSB_FLAGGED")

        if live_data.get("urlhaus_status") == "ok":
            score += 45
            reasons.append("URLHaus lists this link as a known malware distribution address.")
            tech_flags.append("URLHAUS_LISTED")

        abuse = live_data.get("abuseipdb")
        if isinstance(abuse, dict) and abuse.get("abuse_confidence_score", 0) >= 50:
            score += 30
            reasons.append(
                f"AbuseIPDB reports high abuse confidence ({abuse['abuse_confidence_score']}%) for the host IP ({abuse['ip']})."
            )
            tech_flags.append("ABUSEIPDB_FLAGGED")

        # TLS certificate / handshake failure scoring
        tls_kind = live_data.get("tls_error_kind")
        tls_err_msg = str(live_data.get("tls_error", "invalid certificate"))
        if tls_kind != "cert_verification_failed":
            chain_hops = live_data.get("redirect_chain")
            if isinstance(chain_hops, list):
                for hop in chain_hops:
                    hop_err = str(hop.get("error", "")) if isinstance(hop, dict) else ""
                    if "CERTIFICATE_VERIFY_FAILED" in hop_err:
                        tls_kind = "cert_verification_failed"
                        tls_err_msg = hop_err
                        live_data["tls_error_kind"] = "cert_verification_failed"
                        live_data["tls_error"] = hop_err
                        break

        if tls_kind == "cert_verification_failed":
            score += 32
            reasons.append(
                f"This website failed HTTPS security certificate verification ({tls_err_msg})."
            )
            tech_flags.append("TLS_CERT_ERROR")
        elif tls_kind == "ssl_handshake_failed":
            score += 18
            reasons.append("This website failed an HTTPS/TLS security handshake.")
            tech_flags.append("TLS_HANDSHAKE_ERROR")

        tls_info = live_data.get("tls_cert")
        if isinstance(tls_info, dict) and isinstance(tls_info.get("days_remaining"), int) and tls_info["days_remaining"] < 0:
            score += 30
            reasons.append("This website's security certificate (TLS/SSL) is expired.")
            tech_flags.append("TLS_EXPIRED")

        # RDAP domain age scoring
        rdap = live_data.get("rdap_domain_age")
        if isinstance(rdap, dict) and isinstance(rdap.get("age_days"), int):
            age_days = rdap["age_days"]
            dom_label = rdap.get("domain", reg_domain)
            reg_date = rdap.get("registered_utc", "recently")
            if age_days < 30:
                score += 32
                reasons.append(
                    f"This domain ({dom_label}) is brand new — registered only {age_days} day(s) ago ({reg_date}), "
                    "which is very common for disposable scam sites."
                )
                tech_flags.append("NEWLY_REGISTERED_DOMAIN")
            elif age_days < 90:
                score += 12
                reasons.append(
                    f"This domain ({dom_label}) was registered recently ({age_days} days ago on {reg_date})."
                )
                tech_flags.append("RECENTLY_REGISTERED_DOMAIN")

        # Blocked unsafe redirects & final-hop offline scan
        chain = live_data.get("redirect_chain")
        if isinstance(chain, list):
            for hop in chain:
                if not isinstance(hop, dict):
                    continue
                blocked = hop.get("blocked_reason")
                if blocked == "private_or_local_redirect" and "PRIVATE_IP_REDIRECT" not in tech_flags:
                    score += 35
                    reasons.append(
                        f"This link tries to redirect to a private or local network address ({hop.get('url', 'local host')})."
                    )
                    tech_flags.append("PRIVATE_IP_REDIRECT")
                elif blocked == "non_http_redirect" and "NON_HTTP_REDIRECT" not in tech_flags:
                    score += 35
                    reasons.append(
                        f"This link redirects to a non-web protocol ({hop.get('url', 'unknown scheme')})."
                    )
                    tech_flags.append("NON_HTTP_REDIRECT")

        if isinstance(final_raw, str) and final_raw:
            dest_res = scan_url(final_raw, enable_live=False)
            live_data["final_destination_scan"] = {
                "defanged_url": dest_res.defanged_url,
                "registrable_domain": dest_res.registrable_domain,
                "score": dest_res.score,
                "verdict": dest_res.verdict,
                "flags": dest_res.technical_flags,
            }
            cross_domain = bool(dest_res.registrable_domain and dest_res.registrable_domain != reg_domain)
            if cross_domain and dest_res.score >= 25:
                score += min(45, dest_res.score)
                reasons.append(
                    f"This link redirects to a different, suspicious destination ({dest_res.defanged_url}): "
                    f"{dest_res.reasons[0]}"
                )
                tech_flags.append("REDIRECT_TO_SUSPICIOUS_DEST")
                for tf in dest_res.technical_flags:
                    prefixed = f"REDIRECT_DEST_{tf}"
                    if prefixed not in tech_flags:
                        tech_flags.append(prefixed)
            elif not cross_domain and dest_res.score > score:
                new_flags = [tf for tf in dest_res.technical_flags if tf not in tech_flags]
                if new_flags:
                    score += min(35, dest_res.score - score)
                    reasons.append(
                        f"This link redirects to a riskier page on the same site ({dest_res.defanged_url}): "
                        f"{dest_res.reasons[0]}"
                    )
                    for tf in new_flags:
                        prefixed = f"REDIRECT_DEST_{tf}"
                        if prefixed not in tech_flags:
                            tech_flags.append(prefixed)

    score = max(0, min(100, score))
    if score >= 65:
        verdict = "High Risk"
    elif score >= 30:
        verdict = "Caution"
    else:
        verdict = "Low Risk"

    if not reasons:
        reasons.append("No common phishing tricks or suspicious link patterns were found.")

    return URLScanResult(
        original_url=raw_url,
        refanged_url=candidate,
        defanged_url=defanged,
        score=score,
        verdict=verdict,
        host=host,
        registrable_domain=reg_domain,
        scheme=scheme,
        port=port,
        reasons=reasons,
        technical_flags=tech_flags,
        live_enrichment=live_data,
    )