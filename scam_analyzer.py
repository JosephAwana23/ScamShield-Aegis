"""ScamShield-Aegis Text/Message Scam & Impersonation Analyzer.

Pure Python standard library only. Works 100% offline with zero API keys.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from url_scanner import (
    CONFUSABLE_MAP,
    PROTECTED_BRANDS,
    SUSPICIOUS_TLDS,
    URLScanResult,
    defang_url,
    extract_registrable_domain,
    looks_like_single_url,
    scan_url,
)


# Zero-width & invisible Unicode formatting characters often used to bypass filters
ZERO_WIDTH_CHARS = {
    "\u200b": "Zero-Width Space",
    "\u200c": "Zero-Width Non-Joiner",
    "\u200d": "Zero-Width Joiner",
    "\u200e": "Left-to-Right Mark",
    "\u200f": "Right-to-Left Mark",
    "\u2060": "Word Joiner",
    "\ufeff": "Byte Order Mark / Zero-Width No-Break Space",
    "\u00ad": "Soft Hyphen",
}

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "mail.com",
    "gmx.com", "zoho.com", "yandex.com",
}

# Brand / organization names used for contact-mismatch detection
CLAIMED_ORGANIZATIONS = [
    "irs", "social security", "ssa", "fbi", "dhs", "medicare", "dmv",
    "chase", "wells fargo", "bank of america", "citibank", "capital one",
    "paypal", "apple", "microsoft", "google", "amazon", "netflix",
    "usps", "fedex", "ups", "dhl", "linkedin", "indeed", "walmart",
    "target", "costco", "coinbase", "zelle", "venmo",
]

# Multi-word display-name aliases mapped to keys in PROTECTED_BRANDS
BRAND_DISPLAY_ALIASES: Dict[str, str] = {
    "wellsfargo": "wells fargo",
    "bankofamerica": "bank of america",
    "capitalone": "capital one",
    "cashapp": "cash app",
}

# Rule definitions: (rule_id, score, plain_english_reason, regex_patterns)
SCAM_RULES: List[Tuple[str, int, str, List[str]]] = [
    (
        "URGENCY_FEAR",
        18,
        "Uses high-pressure urgency or fear (trying to make you act before you think).",
        [
            r"\b(urgent|immediately|act now|right away|final notice|last warning|within \d+\s*(hours?|hrs?|minutes?|mins?))\b",
            r"\b(account (will be|has been) (suspended|locked|closed|terminated|frozen))\b",
            r"\b(legal action|warrant|arrest|lawsuit|penalty|fine|seized|garnish|suspended)\b",
            r"\b(unauthorized (activity|login|charge|attempt|transaction)|suspicious (activity|login))\b",
        ],
    ),
    (
        "PAYMENT_GIFT_CRYPTO",
        32,
        "Asks for unusual or irreversible payment (gift cards, crypto, wire transfer, or cash apps).",
        [
            r"\b(gift\s*cards?|apple\s*card|google\s*play\s*card|steam\s*card|target\s*card|razer\s*gold|vanilla\s*visa)\b",
            r"\b(bitcoin|btc|crypto(currency)?|ethereum|eth|usdt|wallet\s*address|crypto\s*atm)\b",
            r"\b(wire\s*transfer|western\s*union|moneygram|cash\s*app|zelle|venmo|prepaid\s*card|cashiers?\s*check)\b",
        ],
    ),
    (
        "OTP_CREDENTIAL_HARVEST",
        30,
        "Asks for a one-time passcode (OTP), password, PIN, or sensitive personal ID.",
        [
            r"\b(one[- ]?time\s*(code|passcode|password)|otp|2fa\s*code|verification\s*code|security\s*code|6[- ]digit\s*code)\b",
            r"\b(read (me|us) the code|send (me|us) the code|reply with (the )?code|enter your password)\b",
            r"\b(social\s*security\s*number|\bssn\b|bank\s*account\s*number|routing\s*number|pin\s*number|card\s*cvv)\b",
        ],
    ),
    (
        "GOV_TAX_IMPERSONATION",
        24,
        "Claims to be from a government agency (like the IRS, Social Security, or law enforcement) demanding action.",
        [
            r"\b(irs|internal revenue service|social security administration|\bssa\b|medicare|customs|department of homeland)\b",
            r"\b(tax refund|back taxes|overdue tax|social security number (has been )?suspended)\b",
        ],
    ),
    (
        "DELIVERY_SCAM",
        30,
        "Mentions a missing package, delivery fee, or address update — a very common text phishing lure.",
        [
            r"\b(usps|fedex|ups|dhl|parcel|package|delivery)\b.{0,80}\b(held|unable to deliver|address|redelivery|customs fee|incomplete|pending)\b",
            r"\b(incomplete address|missing house number|confirm your delivery|small redelivery fee)\b",
        ],
    ),
    (
        "TOLL_DMV_SCAM",
        30,
        "Claims you owe an unpaid road toll, parking fine, or DMV fee — one of the most common smishing scams.",
        [
            r"\b(e-?zpass|ez-?pass|fastrak|sunpass|txtag|i-?pass|peach\s*pass|toll\s*(road|way|fee|balance|invoice|agency|service))\b.{0,90}\b(unpaid|overdue|balance|fee|late|fine|suspend|pay|settle|outstanding)\b",
            r"\b(unpaid\s*toll|outstanding\s*toll|toll\s*violation|toll\s*evasion|dmv|department\s*of\s*motor\s*vehicles|parking\s*(ticket|citation|fine))\b.{0,90}\b(suspend|revok|penalty|late\s*fee|pay|license|registration|deadline|immediately|24\s*hours?)\b",
            r"\b(driving\s*privileges|driver'?s?\s*license|vehicle\s*registration)\b.{0,80}\b(suspend|revok|cancel|penalt)\b",
        ],
    ),
    (
        "WRONG_NUMBER_CRYPTO_SCAM",
        30,
        "Uses a 'wrong number' social opener or promises guaranteed crypto/trading profits — classic signs of a pig-butchering investment scam.",
        [
            r"\b(sorry,?\s*wrong\s*number|wrong\s*number\s*sorry|hope\s*i\s*didn'?t\s*bother\s*you|fate\s*brought\s*us\s*together)\b.{0,120}\b(whatsapp|telegram|assistant|friends|acquainted|nice\s*to\s*meet|crypto|trading|invest|profit)\b",
            r"\b(crypto\s*(trading|mining|arbitrage|signals?|platform|liquidity)|guaranteed\s*(daily\s*)?(returns?|profits?)|passive\s*income\s*(daily|weekly)|forex\s*signals?|usdt\s*(wallet|mining|node))\b",
        ],
    ),
    (
        "TECH_SUPPORT_SCAM",
        24,
        "Claims your device or account is infected/hacked and asks you to call a number or install remote software.",
        [
            r"\b(virus|malware|infected|trojan|hacked|breached|compromised)\b.{0,80}\b(call|support|helpline|install|remote)\b",
            r"\b(anydesk|teamviewer|ultraviewer|logmein|rustdesk|quick\s*assist)\b",
            r"\b(windows\s*defender|norton|mcafee|geek\s*squad|apple\s*support|microsoft\s*support)\b.{0,80}\b(charge|renew|invoice|call|refund)\b",
        ],
    ),
    (
        "JOB_RECRUITER_SCAM",
        28,
        "Shows strong signs of a fake job or recruiter scam (unrealistic pay, off-platform chat, or check/equipment fee).",
        [
            r"\b(whatsapp|telegram|signal|google\s*chat|microsoft\s*teams)\b.{0,80}\b(interview|hiring|job|recruiter|hr|position)\b",
            r"\b(interview|hiring|job|recruiter|remote\s*position)\b.{0,80}\b(whatsapp|telegram|signal)\b",
            r"\b(no experience (needed|required)|work from home|easy daily pay|daily tasks?|rate apps?|optimize apps?)\b.{0,80}\b(\$|pay|earn|hour|day|week)\b",
            r"\b(send you a check|mobile deposit|buy (office )?equipment|home office stipend|starter kit|training fee|background check fee)\b",
            r"\b(earn\s*\$?\d{2,4}\s*(per|a|\/)\s*(hour|hr|day))\b",
        ],
    ),
    (
        "PRIZE_LOTTERY_SCAM",
        22,
        "Promises an unexpected prize, grant, inheritance, or free reward.",
        [
            r"\b(congratulations!?\s*you('ve| have)?\s*won|selected as a winner|claim your (prize|reward|grant)|sweepstakes|lottery)\b",
        ],
    ),
    (
        "BANK_IMPERSONATION",
        18,
        "References a bank, payment app, or account alert asking you to click a link or confirm details.",
        [
            r"\b(chase|wells fargo|bank of america|citibank|capital one|paypal|zelle|venmo|cash app)\b.{0,90}\b(verify|confirm|suspended|locked|fraud|alert|unusual|click|refund)\b",
        ],
    ),
]

_COMMON_BARE_TLDS = (
    {
        "com", "net", "org", "gov", "edu", "io", "co", "ai", "app", "dev",
        "me", "us", "uk", "ca", "ly", "gg", "at", "cc", "gd", "gy", "in",
        "st", "info", "biz",
    }
    | SUSPICIOUS_TLDS
)
_BARE_TLD_PATTERN = "|".join(sorted(_COMMON_BARE_TLDS, key=len, reverse=True))

URL_EXTRACT_RE = re.compile(
    r"(?:(?:hxxps?|https?|h\*\*ps?)://[^\s<>\"')]+)"
    r"|(?:www\.[^\s<>\"')]+)"
    r"|(?:\b[a-zA-Z0-9-]+(?:\[\.\]|\(\.\)|\.){1}[a-zA-Z0-9-]+(?:\[\.\]|\(\.\)|\.){1}[a-zA-Z]{2,}(?:/[^\s<>\"')]*)?)"
    r"|(?:\b[a-zA-Z0-9-]+\[\.\][a-zA-Z]{2,}(?:/[^\s<>\"')]*)?)"
    rf"|(?:\b[a-zA-Z0-9-]+\.(?:{_BARE_TLD_PATTERN})(?:/[^\s<>\"')]*)?(?![a-zA-Z0-9-]))",
    flags=re.IGNORECASE,
)

EMAIL_EXTRACT_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
PHONE_EXTRACT_RE = re.compile(
    r"(?:(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4})"
)


@dataclass
class UnicodeReport:
    zero_width_count: int = 0
    zero_width_types: List[str] = field(default_factory=list)
    confusable_count: int = 0
    mixed_script_words: List[str] = field(default_factory=list)
    combining_diacritic_bursts: int = 0
    normalized_text: str = ""


@dataclass
class ScamAnalysisResult:
    score: int
    verdict: str  # "Low Risk" | "Caution" | "High Risk"
    verdict_label: str  # "Safe-looking" | "Be Careful" | "Likely Scam"
    reasons: List[str] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    technical_flags: List[str] = field(default_factory=list)
    extracted_urls: List[str] = field(default_factory=list)
    extracted_emails: List[str] = field(default_factory=list)
    extracted_phones: List[str] = field(default_factory=list)
    url_results: List[URLScanResult] = field(default_factory=list)
    unicode_issues: List[str] = field(default_factory=list)
    normalized_text: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "reasons": self.reasons,
            "next_steps": self.next_steps,
            "technical_flags": self.technical_flags,
            "extracted_urls_defanged": [defang_url(u) for u in self.extracted_urls],
            "extracted_emails": self.extracted_emails,
            "extracted_phones": self.extracted_phones,
            "url_results": [r.to_dict() for r in self.url_results],
            "unicode_issues": self.unicode_issues,
        }


def _detect_script(ch: str) -> str:
    code = ord(ch)
    if 0x0041 <= code <= 0x007A:
        return "LATIN"
    if 0x0400 <= code <= 0x04FF:
        return "CYRILLIC"
    if 0x0370 <= code <= 0x03FF:
        return "GREEK"
    return "OTHER"


def inspect_unicode(text: str) -> UnicodeReport:
    """Detect hidden zero-width characters, confusable lookalikes, and Zalgo diacritics."""
    zw_found: List[str] = []
    zw_count = 0
    for ch in text:
        if ch in ZERO_WIDTH_CHARS:
            zw_count += 1
            label = ZERO_WIDTH_CHARS[ch]
            if label not in zw_found:
                zw_found.append(label)

    zalgo_bursts = len(re.findall(r"[\u0300-\u036f]{3,}", text))

    confusable_count = 0
    mixed_words: List[str] = []
    for word in re.findall(r"\S+", text):
        scripts = {_detect_script(c) for c in word if c.isalpha()}
        scripts.discard("OTHER")
        if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
            mixed_words.append(word[:40])
            confusable_count += 1
        else:
            for c in word:
                if c in CONFUSABLE_MAP and _detect_script(c) in ("CYRILLIC", "GREEK"):
                    confusable_count += 1

    cleaned = "".join(ch for ch in text if ch not in ZERO_WIDTH_CHARS)
    cleaned = cleaned.translate(CONFUSABLE_MAP)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = "".join(ch for ch in cleaned if not (0x0300 <= ord(ch) <= 0x036F))

    return UnicodeReport(
        zero_width_count=zw_count,
        zero_width_types=zw_found,
        confusable_count=confusable_count,
        mixed_script_words=mixed_words[:5],
        combining_diacritic_bursts=zalgo_bursts,
        normalized_text=cleaned,
    )


def _extract_entities(text: str) -> Tuple[List[str], List[str], List[str]]:
    emails = sorted({m.group(0) for m in EMAIL_EXTRACT_RE.finditer(text)})
    phones = sorted({m.group(0).strip() for m in PHONE_EXTRACT_RE.finditer(text)})

    raw_urls: List[str] = []
    email_domains = {e.split("@", 1)[1].lower() for e in emails}
    for m in URL_EXTRACT_RE.finditer(text):
        u = m.group(0).rstrip(".,;:!?)")
        if u.lower() in email_domains:
            continue
        if m.start() > 0 and text[m.start() - 1] == "@":
            continue
        if m.end() < len(text) and text[m.end()] == "@":
            continue
        if any(u.lower() in e.lower() for e in emails):
            continue
        if u not in raw_urls:
            raw_urls.append(u)

    return raw_urls, emails, phones


def _match_brand_in_display_name(display_name: str) -> Optional[Tuple[str, List[str]]]:
    """Match a protected brand inside an email From display name using word boundaries."""
    lower_disp = display_name.strip().strip('"').strip("'").lower()
    if not lower_disp:
        return None
    for brand, official_domains in PROTECTED_BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", lower_disp):
            return brand, official_domains
        alias = BRAND_DISPLAY_ALIASES.get(brand)
        if alias and re.search(rf"\b{re.escape(alias)}\b", lower_disp):
            return alias, official_domains
    return None


def _inspect_email_headers(norm_text: str) -> Tuple[int, List[str], List[str]]:
    """Inspect pasted raw email headers for Reply-To, Display-Name, and SPF/DKIM/DMARC issues."""
    pts = 0
    reasons: List[str] = []
    flags: List[str] = []

    # Unfold multi-line RFC 5322 headers for reliable header-line matching
    unfolded = re.sub(r"\r?\n[ \t]+", " ", norm_text)

    # 1. Reply-To domain mismatch
    from_match = re.search(
        r"^from:\s*.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))",
        unfolded,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    reply_match = re.search(
        r"^reply-to:\s*.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))",
        unfolded,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if from_match and reply_match:
        from_dom = from_match.group(2).lower()
        reply_dom = reply_match.group(2).lower()
        if from_dom != reply_dom:
            pts += 22
            reasons.append(
                f"The email claims to be from '{from_dom}', but hitting Reply sends your message to a different domain ('{reply_dom}')."
            )
            flags.append("REPLY_TO_MISMATCH")

    # 2. Display-name brand impersonation (e.g., "PayPal Security" <alert@sketchy.xyz>)
    disp_match = re.search(
        r"^from:\s*([^<\r\n]+?)\s*<\s*([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))\s*>",
        unfolded,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if disp_match:
        display_name = disp_match.group(1).strip().strip('"').strip("'")
        sender_email = disp_match.group(2).lower()
        sender_reg_domain = extract_registrable_domain(disp_match.group(3).lower())
        brand_hit = _match_brand_in_display_name(display_name)
        if brand_hit:
            brand_label, official_domains = brand_hit
            if sender_reg_domain not in official_domains:
                pts += 28
                reasons.append(
                    f"The sender's display name pretends to be '{display_name}' ({brand_label}), "
                    f"but the actual email address is from an unrelated domain ({sender_email})."
                )
                flags.append("EMAIL_DISPLAY_NAME_SPOOF")

    # 3. Failed SPF / DKIM / DMARC checks in Authentication-Results or Received-SPF headers
    failed_mechs: List[str] = []
    for m in re.finditer(r"^authentication-results:\s*(.+)$", unfolded, flags=re.IGNORECASE | re.MULTILINE):
        header_val = m.group(1).lower()
        if re.search(r"\bspf=(?:fail|softfail)\b", header_val) and "SPF" not in failed_mechs:
            failed_mechs.append("SPF")
        if re.search(r"\bdkim=fail\b", header_val) and "DKIM" not in failed_mechs:
            failed_mechs.append("DKIM")
        if re.search(r"\bdmarc=fail\b", header_val) and "DMARC" not in failed_mechs:
            failed_mechs.append("DMARC")

    if re.search(r"^received-spf:\s*(?:fail|softfail)\b", unfolded, flags=re.IGNORECASE | re.MULTILINE):
        if "SPF" not in failed_mechs:
            failed_mechs.append("SPF")

    if failed_mechs:
        pts += 30 if len(failed_mechs) >= 2 else 24
        joined = ", ".join(failed_mechs)
        reasons.append(
            f"Email security checks failed ({joined}) in the message headers, which strongly suggests the sender address was forged or spoofed."
        )
        flags.append("EMAIL_AUTH_FAIL")

    return pts, reasons, flags


def _build_next_steps(verdict: str, flags: List[str]) -> List[str]:
    steps: List[str] = []
    if verdict == "High Risk":
        steps.append("Stop and do NOT click any links, reply, download files, or call numbers inside this message.")
    elif verdict == "Caution":
        steps.append("Pause before acting — verify this message independently using an official website or app you type yourself.")
    else:
        steps.append("This looks low-risk, though it is still smart to confirm unexpected requests directly with the sender.")

    if any("OTP_CREDENTIAL_HARVEST" in f for f in flags):
        steps.append("Never share a 6-digit passcode or password by text, email, or phone — real support teams will never ask.")
    if any("PAYMENT_GIFT_CRYPTO" in f for f in flags):
        steps.append("Real employers, banks, and government agencies do NOT accept gift cards, crypto, or wire transfers.")
    if any("TOLL_DMV_SCAM" in f for f in flags):
        steps.append("Check your official toll agency or state DMV website directly by typing the address yourself — never pay from a text link.")
    if any("WRONG_NUMBER_CRYPTO_SCAM" in f for f in flags):
        steps.append("Do not reply to suspicious 'wrong number' texts or move chats to WhatsApp/Telegram, and never send money to trading platforms recommended by strangers.")
    if any("JOB_RECRUITER_SCAM" in f for f in flags):
        steps.append("Verify the job directly on the company's official careers page. Never deposit a check to buy equipment.")
    if any("TECH_SUPPORT_SCAM" in f for f in flags):
        steps.append("Do not install remote-access tools (like AnyDesk or TeamViewer) for someone who contacted you unexpectedly.")
    if any("EMAIL_DISPLAY_NAME_SPOOF" in f or "EMAIL_AUTH_FAIL" in f for f in flags):
        steps.append("Mark this email as phishing/spam in your inbox and contact the company directly via its official app or website.")
    if any("URL_SHORTENER" in f for f in flags):
        steps.append("Avoid clicking shortened links from strangers; ask the sender for the full official web address instead.")
    if any("TLS_CERT_ERROR" in f or "NEWLY_REGISTERED_DOMAIN" in f for f in flags):
        steps.append("Do not enter passwords or payment details on newly created sites or sites with security certificate errors.")

    if verdict in ("High Risk", "Caution"):
        steps.append("If you already shared a password, change it immediately and turn on two-factor authentication (2FA).")
        steps.append("You can save a tamper-evident scan log from this tool if you want to report the scam to reportfraud.ftc.gov or ic3.gov.")

    return steps


def analyze_message(text: str, enable_live_urls: bool = False) -> ScamAnalysisResult:
    """Analyze a suspicious text, email, recruiter message, or standalone URL."""
    raw = (text or "").strip()
    if not raw:
        return ScamAnalysisResult(
            score=0,
            verdict="Low Risk",
            verdict_label="Safe-looking",
            reasons=["Paste a suspicious message, email, or link to check its safety."],
            next_steps=["Enter text or a URL above and click Check Safety."],
        )

    uni = inspect_unicode(raw)
    norm_text = uni.normalized_text
    lower_text = norm_text.lower()

    urls, emails, phones = _extract_entities(norm_text)
    if not urls and looks_like_single_url(norm_text):
        urls = [norm_text]

    score = 0
    reasons: List[str] = []
    tech_flags: List[str] = []
    unicode_issues: List[str] = []

    # 1. Unicode obfuscation checks
    if uni.zero_width_count > 0:
        score += 18
        msg = f"Contains {uni.zero_width_count} invisible/zero-width character(s) often used to sneak past spam filters."
        reasons.append(msg)
        unicode_issues.append(f"Zero-width chars ({uni.zero_width_count}): {', '.join(uni.zero_width_types)}")
        tech_flags.append("UNICODE_ZERO_WIDTH")

    if uni.mixed_script_words:
        score += 22
        reasons.append("Contains lookalike Cyrillic or Greek letters mixed into English words to disguise keywords or links.")
        unicode_issues.append(f"Mixed-script words: {', '.join(uni.mixed_script_words)}")
        tech_flags.append("UNICODE_MIXED_SCRIPT")
    elif uni.confusable_count >= 2:
        score += 12
        reasons.append("Contains unusual lookalike characters that resemble normal English letters.")
        unicode_issues.append(f"Confusable character count: {uni.confusable_count}")
        tech_flags.append("UNICODE_CONFUSABLES")

    if uni.combining_diacritic_bursts > 0:
        score += 14
        reasons.append("Contains stacked/garbled accent marks (Zalgo text), sometimes used to hide scam wording.")
        unicode_issues.append(f"Diacritic bursts: {uni.combining_diacritic_bursts}")
        tech_flags.append("UNICODE_ZALGO")

    # 2. Content pattern rules
    for rule_id, pts, explanation, patterns in SCAM_RULES:
        matched = False
        for pat in patterns:
            if re.search(pat, lower_text, flags=re.IGNORECASE | re.DOTALL):
                matched = True
                break
        if matched:
            score += pts
            reasons.append(explanation)
            tech_flags.append(rule_id)

    # 3. Free webmail & raw email header spoofing / authentication checks
    claimed_org = next((org for org in CLAIMED_ORGANIZATIONS if re.search(rf"\b{re.escape(org)}\b", lower_text)), None)
    free_senders = [e for e in emails if e.split("@", 1)[1].lower() in FREE_WEBMAIL_DOMAINS]
    if claimed_org and free_senders:
        score += 24
        reasons.append(
            f"Mentions '{claimed_org.title()}' but uses a free personal email address ({free_senders[0]}) "
            "instead of an official company domain."
        )
        tech_flags.append("FREE_WEBMAIL_IMPERSONATION")

    hdr_pts, hdr_reasons, hdr_flags = _inspect_email_headers(norm_text)
    score += hdr_pts
    reasons.extend(hdr_reasons)
    tech_flags.extend(hdr_flags)

    # 4. Scan all extracted URLs
    url_results: List[URLScanResult] = []
    max_url_score = 0
    is_short_input = len(raw.split()) <= 3
    for u in urls[:10]:
        res = scan_url(u, enable_live=enable_live_urls)
        url_results.append(res)
        max_url_score = max(max_url_score, res.score)
        if res.score >= 25 or (is_short_input and res.score > 0):
            for r_text in res.reasons[:2]:
                reasons.append(f"Suspicious link found ({res.defanged_url}): {r_text}")
        for tf in res.technical_flags:
            prefixed = f"URL_{tf}"
            if prefixed not in tech_flags:
                tech_flags.append(prefixed)

    # 4b. Bump common scam/impersonation lures paired with any unverified link to at least Caution
    lure_flags = {
        "DELIVERY_SCAM",
        "TOLL_DMV_SCAM",
        "BANK_IMPERSONATION",
        "GOV_TAX_IMPERSONATION",
        "TECH_SUPPORT_SCAM",
        "PRIZE_LOTTERY_SCAM",
        "JOB_RECRUITER_SCAM",
    }
    official_domains = {dom for doms in PROTECTED_BRANDS.values() for dom in doms}
    has_unverified_url = any(ur.registrable_domain not in official_domains for ur in url_results)
    if has_unverified_url and any(f in lure_flags for f in tech_flags):
        score = max(score, 35)
        reasons.append("Combines a common scam or impersonation lure with a link to an unverified website.")
        tech_flags.append("LURE_WITH_UNVERIFIED_LINK")

    # Blend URL risk into overall score
    if urls:
        score = max(score, max_url_score) if is_short_input else score + int(max_url_score * 0.55)

    # 5. Bonus when multiple high-risk flags appear together
    high_signal_flags = {
        "URGENCY_FEAR",
        "PAYMENT_GIFT_CRYPTO",
        "OTP_CREDENTIAL_HARVEST",
        "JOB_RECRUITER_SCAM",
        "TOLL_DMV_SCAM",
        "WRONG_NUMBER_CRYPTO_SCAM",
        "EMAIL_AUTH_FAIL",
    }
    hits = sum(1 for f in tech_flags if f in high_signal_flags)
    if hits >= 2:
        score += 12

    score = max(0, min(100, score))
    if score >= 65:
        verdict = "High Risk"
        verdict_label = "Likely Scam"
    elif score >= 30:
        verdict = "Caution"
        verdict_label = "Be Careful"
    else:
        verdict = "Low Risk"
        verdict_label = "Safe-looking"

    if not reasons:
        reasons.append("No common scam wording, impersonation clues, or risky links were detected.")

    next_steps = _build_next_steps(verdict, tech_flags)

    return ScamAnalysisResult(
        score=score,
        verdict=verdict,
        verdict_label=verdict_label,
        reasons=reasons,
        next_steps=next_steps,
        technical_flags=tech_flags,
        extracted_urls=urls,
        extracted_emails=emails,
        extracted_phones=phones,
        url_results=url_results,
        unicode_issues=unicode_issues,
        normalized_text=norm_text,
    )