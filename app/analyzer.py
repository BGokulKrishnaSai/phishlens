"""Turn a raw email into a calibrated risk verdict with plain-English signals."""

from __future__ import annotations

import html as html_lib
import math
import re
from datetime import datetime, timezone
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlsplit

from phish_loop import TextDetector
from phish_loop.data import load_examples

from .database import utc_now

# The raw model often outputs 0.99999 or 0.00001. A fixed temperature keeps
# the ranking and the 0.5 decision boundary, but gives readable percentages.
DISPLAY_TEMPERATURE = 6.0
PHISHING_THRESHOLD = 0.90
SUSPICIOUS_THRESHOLD = 0.50

_MODEL: TextDetector | None = None

_SIGNAL_RULES = [
    (
        "urgency",
        "Urgent language",
        "Uses time pressure or a short deadline.",
        re.compile(
            r"\b(urgent|immediately|right now|asap|within \d+ (?:hours?|minutes?|days?)|"
            r"final notice|expires? (?:today|tonight|soon)|before \d|last chance|act now)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credentials",
        "Sign-in or identity request",
        "Mentions passwords, sign-in, or identity checks.",
        re.compile(
            r"\b(password|passcode|pin|log in|login|sign in|verify your|confirm your|"
            r"re-?verify|recovery phrase|security code|one-?time code|identity)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "account_threat",
        "Account threat",
        "Mentions account limits, locks, or closure.",
        re.compile(
            r"\b(suspend(?:ed|sion)?|locked|restricted|deactivated|closed|terminated|"
            r"cancelled|deleted|frozen|unusual activity|unusual sign-?in|policy violation)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "money",
        "Payment or financial details",
        "Mentions money, cards, or bank details.",
        re.compile(
            r"\b(payment|pay now|wire transfer|gift cards?|bitcoin|crypto|bank details|"
            r"bank account|card number|card details|billing|invoice|clearance fee|fee|"
            r"refund|prize|won)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "greeting",
        "Generic greeting",
        "Opens with a generic greeting instead of your name.",
        re.compile(
            r"(?:^|\n)\s*dear\s+(?:customer|user|member|valued member|client|sir|madam)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secrecy",
        "Unusual request",
        "Asks for secrecy or an unusual reply.",
        re.compile(
            r"\b(do not tell|keep this confidential|reply with|send (?:me )?the codes|"
            r"personal email|reimburse you later)\b",
            re.IGNORECASE,
        ),
    ),
]

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_HIGH_RISK_ENDINGS = (".top", ".xyz", ".click", ".zip", ".mov", ".country", ".stream")


def get_model() -> TextDetector:
    global _MODEL
    if _MODEL is None:
        phishing, benign = load_examples()
        model = TextDetector(threshold=0.5)
        model.fit(
            phishing + benign,
            [1] * len(phishing) + [0] * len(benign),
            epochs=70,
            seed=7,
        )
        _MODEL = model
    return _MODEL


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    value_exp = math.exp(value)
    return value_exp / (1.0 + value_exp)


def calibrated_score(raw_probability: float) -> float:
    bounded = min(max(raw_probability, 1e-12), 1.0 - 1e-12)
    logit = math.log(bounded / (1.0 - bounded))
    return _sigmoid(logit / DISPLAY_TEMPERATURE)


def verdict_for(score: float) -> str:
    if score >= PHISHING_THRESHOLD:
        return "phishing"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "safe"


def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    found = []
    for match in _URL_RE.findall(html_lib.unescape(text)):
        url = match.rstrip(".,;:!?)]}>'\"")
        if len(url) > 8:
            found.append(url)
    return found


def inspect_link(url: str) -> dict[str, Any]:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    flags: list[str] = []

    if parsed.scheme.lower() == "http":
        flags.append("Not encrypted (HTTP)")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        flags.append("Uses an IP address instead of a name")
    if "xn--" in host:
        flags.append("Uses encoded lookalike characters")
    if "@" in parsed.netloc:
        flags.append("Hides the real destination")
    if host.count("-") >= 2 or len(host) > 36:
        flags.append("Long or hyphenated domain")
    if host.endswith(_HIGH_RISK_ENDINGS):
        flags.append("High-risk domain ending")
    if re.search(
        r"(login|signin|sign-in|verify|secure|account|update|webscr|billing|password)",
        url,
        re.IGNORECASE,
    ):
        flags.append("Uses sign-in words in the address")

    return {"url": url, "domain": host or parsed.netloc, "flags": flags}


def collect_signals(subject: str, body: str) -> list[dict[str, str]]:
    haystack = f"{subject}\n{body}"
    signals = []
    for key, title, detail, pattern in _SIGNAL_RULES:
        if pattern.search(haystack):
            signals.append({"key": key, "title": title, "detail": detail})
    return signals


def analyze_email(
    subject: str,
    body: str,
    *,
    html: str = "",
    explicit_links: list[str] | None = None,
) -> tuple[float, str, list[dict[str, str]], list[dict[str, Any]]]:
    model_input = f"{subject}\n\n{body}".strip()[:12000]
    raw_score = get_model().score(model_input)
    score = round(calibrated_score(raw_score), 4)
    verdict = verdict_for(score)

    signals = collect_signals(subject, body)

    raw_links: list[str] = []
    if explicit_links:
        raw_links.extend(explicit_links)
    if html:
        raw_links.extend(extract_urls(html))
    raw_links.extend(extract_urls(body))

    links: list[dict[str, Any]] = []
    seen: set[str] = set()
    for url in raw_links:
        if url in seen:
            continue
        seen.add(url)
        links.append(inspect_link(url))
        if len(links) >= 12:
            break

    if any(link["flags"] for link in links):
        signals.append(
            {
                "key": "risky_link",
                "title": "Risky link",
                "detail": "Contains a link with at least one warning sign.",
            }
        )
    return score, verdict, signals, links


def build_record(
    *,
    email_id: str,
    source: str,
    sender: str,
    subject: str,
    body: str,
    received_at: str,
    to_email: str = "",
    html: str = "",
    explicit_links: list[str] | None = None,
) -> dict[str, Any]:
    display_name, address = parseaddr(sender or "")
    display_name = (display_name or "").strip().strip('"')
    address = (address or "").strip()
    if not display_name:
        display_name = address.split("@")[0].replace(".", " ").title() if address else "Unknown sender"
    if not address and sender:
        address = sender.strip()

    subject = (subject or "").strip() or "(no subject)"
    cleaned_body = (body or "").strip()
    if len(cleaned_body) > 12000:
        cleaned_body = cleaned_body[:12000].rstrip() + "…"

    score, verdict, signals, links = analyze_email(
        subject,
        cleaned_body,
        html=html,
        explicit_links=explicit_links,
    )
    snippet = re.sub(r"\s+", " ", cleaned_body)[:150].strip()
    if not snippet:
        snippet = "No preview available."

    return {
        "id": email_id,
        "source": source,
        "from_name": display_name,
        "from_email": address,
        "to_email": to_email.strip(),
        "subject": subject,
        "snippet": snippet,
        "body": cleaned_body,
        "received_at": received_at,
        "score": score,
        "verdict": verdict,
        "signals": signals,
        "links": links,
        "scanned_at": utc_now(),
    }


def iso_from_milliseconds(milliseconds: str | int | None) -> str:
    try:
        timestamp = int(milliseconds) / 1000.0
    except (TypeError, ValueError):
        timestamp = datetime.now(timezone.utc).timestamp()
    return (
        datetime.fromtimestamp(timestamp, tz=timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
