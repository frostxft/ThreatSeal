"""Explain header discrepancies using the local directory and configured domains."""

import re
import unicodedata

from .lookalike import compare, within
from .parse import domain, mailbox


def phrase(text, token):
    return (
        re.search(r"(?<!\w)" + re.escape(token.casefold()) + r"(?!\w)", text.casefold())
        is not None
    )


def name_key(value):
    return " ".join(unicodedata.normalize("NFKC", value or "").casefold().split())


def inspect_headers(email, policy, ldap_users, add):
    config = policy.phishing
    targets = policy.internal + policy.competitors + config.protected_domains
    sender = domain(email["from_addr"])
    senders = email["all_from_addrs"]
    if len(senders) > 1 or email["from_header_count"] > 1:
        add(
            "multiple_from",
            "impersonation",
            "The message supplies multiple From addresses or headers.",
            senders,
        )
    lookalikes = []
    for display_name, address in senders:
        host = domain(address)
        lookalikes.extend(
            {"host": host, **match}
            for match in compare(host, targets, config.lookalike_max_distance)
        )
        if not any(within(host, d) for d in policy.internal):
            inspect_display_name(display_name, host, config, ldap_users, add)
    if lookalikes:
        add("sender_lookalike", "lookalike", lookalikes[0]["explanation"], lookalikes)
    reply = domain(mailbox(email["reply_to"])[1])
    if sender and reply and reply != sender:
        add(
            "reply_mismatch",
            "impersonation",
            "Replies go to a different domain than the From address.",
            {"from": sender, "reply_to": reply},
        )
        if any(within(reply, d) for d in config.free_webmail) or compare(
            reply, targets, config.lookalike_max_distance
        ):
            add(
                "reply_suspicious",
                "impersonation",
                "The alternate Reply-To domain is webmail or resembles a protected domain.",
                reply,
            )
    bounce = domain(mailbox(email["return_path"])[1])
    if sender and bounce and bounce != sender:
        add(
            "return_mismatch",
            "auth_header",
            "Return-Path and From domains differ. Vendors may legitimately do this.",
            {"from": sender, "return_path": bounce},
        )
    for method, status in email["auth"].items():
        if status in {"fail", "softfail"}:
            add(
                method + "_fail",
                "auth_header",
                f"Supplied header claims {method.upper()} {status}. The claim has not been verified.",
                {method: status},
            )
    return lookalikes


def inspect_display_name(display_name, sender, config, ldap_users, add):
    name = name_key(display_name)
    for actor, user in ldap_users.items():
        if (
            name
            and name == name_key(user.get("display_name"))
            and any(
                role.casefold() in (user.get("role") or "").casefold()
                for role in config.vip_roles
            )
        ):
            add(
                "vip_external",
                "impersonation",
                "An external From address uses a management or IT name from LDAP.",
                {
                    "actor": actor,
                    "display_name": user["display_name"],
                    "sender_domain": sender,
                },
            )
            break
    brands = [term for term in config.brand_keywords if phrase(name, term)]
    if brands:
        add(
            "brand_external",
            "impersonation",
            "An external display name uses a protected organization or team name.",
            brands,
        )
