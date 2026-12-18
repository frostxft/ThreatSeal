"""One explainable score per message. No messages, URLs, or attachments are executed."""

import hashlib
import ipaddress
import json
import re
from pathlib import PurePath

from .impersonation import inspect_headers, phrase
from .lookalike import compare, within
from .parse import AUTH, DANGEROUS_SCHEMES


def collector(config):
    reasons = {}

    def add(code, category, explanation, evidence):
        points = config.weights.get(code, 0)
        if points and code not in reasons:
            reasons[code] = {
                "code": code,
                "category": category,
                "points": points,
                "severity": "high"
                if points >= 35
                else "medium"
                if points >= 15
                else "low",
                "explanation": explanation,
                "evidence": evidence,
            }

    return reasons, add


def inspection(config, reasons, **fields):
    ordered = sorted(
        reasons.values(), key=lambda reason: (-reason["points"], reason["code"])
    )
    raw = sum(reason["points"] for reason in ordered)
    thresholds = config.verdict_thresholds
    return {
        "score": min(raw, 100),
        "raw_score": raw,
        "verdict": "high"
        if raw >= thresholds["high"]
        else "medium"
        if raw >= thresholds["medium"]
        else "low",
        "top_reason": ordered[0]["explanation"] if ordered else None,
        "categories": sorted({reason["category"] for reason in ordered}),
        "reasons": ordered,
        "ts": None,
        "ad_status": "external",
        "linked_actor": None,
        "target_actor": None,
        "suspected_actor": None,
        "linked_case_url": None,
        "headers": {},
        "urls": [],
        "attachments": [],
        "lookalikes": [],
        "body_preview": None,
        "body_length": 0,
        "body_sha256": None,
        "summary": None,
        **fields,
    }


def score_email(email, policy, ldap_users, history_ctx=None):
    config = policy.phishing
    reasons, add = collector(config)
    lookalikes, status, actor = inspect_headers(email, policy, ldap_users, add)
    text = f"{email['subject']}\n{email['body']}"
    wallet = re.search(
        r"\b(?i:bc1[ac-hj-np-z02-9]{25,62})\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\b0x[a-fA-F0-9]{40}\b",
        text,
    )
    if wallet and re.search(
        r"\b(bitcoin|btc|crypto|usdt|ransom|wallet|eth|decrypt)\b", text, re.IGNORECASE
    ):
        add(
            "crypto_wallet_lure",
            "lure_content",
            "Wallet address appears with cryptocurrency or extortion language.",
            wallet.group(),
        )
    for signal, terms in (
        ("urgency", config.urgency_keywords),
        ("credentials", config.credential_keywords),
        ("financial", config.financial_keywords),
    ):
        found = [term for term in terms if phrase(text, term)]
        if found:
            add(
                signal,
                "lure_content",
                f"Found language associated with {signal} requests.",
                found,
            )
    targets = policy.internal + policy.competitors + config.protected_domains
    if email.get("urls_truncated"):
        add(
            "urls_truncated",
            "lure_content",
            "More than 100 distinct URLs. Review the original message for additional links.",
            {"limit": 100},
        )
    if email.get("dangerous_scheme"):
        add(
            "dangerous_link",
            "lure_content",
            "An additional link uses an executable or embedded-data scheme.",
            {"scheme": email["dangerous_scheme"]},
        )
    for item in email["urls"]:
        if item["scheme"] in DANGEROUS_SCHEMES:
            add(
                "dangerous_link",
                "lure_content",
                "A link uses an executable or embedded-data scheme.",
                {"scheme": item["scheme"]},
            )
            continue
        host, visible = item["host"], item["visible_domain"]
        matches = compare(host, targets, config.lookalike_max_distance)
        lookalikes.extend({"host": host, **match} for match in matches)
        if matches:
            add(
                "link_lookalike",
                "lookalike",
                "Link destination resembles a protected domain.",
                item,
            )
        if visible and not (within(host, visible) or within(visible, host)):
            add(
                "masked_link",
                "lure_content",
                "The visible link name differs from the destination domain.",
                item,
            )
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            add(
                "literal_link",
                "lure_content",
                "A link uses a literal IP address instead of a hostname.",
                item,
            )
        if any(within(host, shortener) for shortener in config.shorteners):
            add(
                "short_link",
                "lure_content",
                "A shortened link conceals the final destination.",
                item,
            )
        if not any(within(host, org) for org in policy.internal) and (
            item.get("scheme") == "http"
            or any(
                tok in host
                for tok in (
                    "login",
                    "verify",
                    "signin",
                    "password",
                    "security-check",
                    "webmail",
                )
            )
        ):
            add(
                "suspicious_link",
                "lure_content",
                "External link uses unencrypted HTTP or a login/verification hostname.",
                item,
            )
    suspicious = [
        name
        for name in email["attachments"]
        if PurePath(name).suffix.casefold() in config.risky_extensions
    ]
    if suspicious:
        add(
            "risky_file",
            "lure_content",
            "Attachment name uses an executable or policy-listed file type.",
            suspicious,
        )
    auth_status = (
        "header_claims_unverified"
        if any(email["auth"][method] != "not_present" for method in AUTH)
        else "not_present"
    )
    ident = hashlib.sha256(json.dumps(email, sort_keys=True).encode()).hexdigest()[:20]
    return inspection(
        config,
        reasons,
        id="live-" + ident,
        source="live",
        body_length=len(email["body"]),
        body_sha256=hashlib.sha256(email["body"].encode()).hexdigest()
        if email["body"]
        else None,
        ad_status=status,
        linked_actor=actor,
        synthetic=False,
        sender=email["from_addr"] or None,
        display_name=email["display_name"] or None,
        recipients_preview=email["to"][:8],
        subject=email["subject"] or None,
        auth_status=auth_status,
        headers={
            key: email[key]
            for key in (
                "from_addr",
                "all_from_addrs",
                "display_name",
                "reply_to",
                "return_path",
                "auth",
            )
        },
        urls=email["urls"],
        attachments=email["attachments"],
        lookalikes=lookalikes,
    )
