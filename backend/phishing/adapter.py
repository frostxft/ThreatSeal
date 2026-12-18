"""Read CERT metadata and reuse CP1 evidence references without changing the snapshot."""

import json
from collections import defaultdict
from functools import lru_cache
from urllib.parse import urlencode

from backend.cases import evidence_events, table_exists
from backend.presentation import identities

from .lookalike import compare, within
from .parse import AUTH
from .score import collector, inspection


def session_links(conn):
    links = defaultdict(list)
    if not table_exists(conn, "scores"):
        return links
    for actor, day, reasons in conn.execute(
        "select actor,day,reasons from scores where reasons like '%\"switch\"%'"
    ):
        for reason in json.loads(reasons):
            if reason["key"] != "switch":
                continue
            for src, ident in reason["refs"]:
                if src == "email":
                    links[ident].append((actor, day, reason))
    return links


def scan(conn, policy, directory, lookup=None):
    config = policy.phishing
    if not table_exists(conn, "events") or "recipient_domains" not in {
        col[1] for col in conn.execute("pragma table_info(events)")
    }:
        return []
    links = session_links(conn)
    targets = tuple(policy.internal + policy.competitors + config.protected_domains)

    @lru_cache(maxsize=16384)
    def external_domains(domains):
        return [
            d
            for d in (domains or "").split(",")
            if d and not any(within(d, org) for org in policy.internal)
        ]

    @lru_cache(maxsize=16384)
    def domain_matches(host):
        return compare(host, targets, config.lookalike_max_distance)

    def classify(event, fresh):
        actor = event["actor"]
        receiver = external_domains(event.get("recipient_domains"))
        reasons, add = collector(config)
        related = links.get(event["id"], [])
        suspected, day = related[0][:2] if related else (None, event["ts"][:10])
        suspect_name = directory.get(suspected, {}).get("display_name")
        actor_name = directory.get(actor, {}).get("display_name")
        if related:
            target_label = f"{actor_name} ({actor})" if actor_name else actor
            suspect_label = (
                f"{suspect_name} ({suspected})" if suspect_name else suspected
            )
            candidate_ids = sorted({link[0] for link in related})
            add(
                "cross_account",
                "impersonation",
                f"Email attributed to {target_label} on {event['pc']} followed a session by {suspect_label}. Operator identity is unconfirmed.",
                {
                    "target_actor": actor,
                    "suspected_actor": suspected,
                    "suspected_actors": candidate_ids,
                    "refs": sorted(
                        {
                            tuple(ref)
                            for _, _, reason in related
                            for ref in reason["refs"]
                        }
                    ),
                },
            )
        matches = [
            {"host": host, **match}
            for host in receiver
            for match in domain_matches(host)
        ]
        if matches:
            add(
                "recipient_lookalike",
                "lookalike",
                "A recipient domain resembles a protected domain.",
                matches,
            )
        attachments = event.get("attachments")
        recipients = event.get("email_to_count") or 0
        hour = int(event["ts"][11:13])
        if fresh and attachments and not policy.start_hour <= hour < policy.end_hour:
            add(
                "domain_novel",
                "behavioral",
                "An off-hours attachment went to an external domain not seen earlier in this account’s available history.",
                fresh,
            )
        # The snapshot recipient count is a per-message count, not a mailing-list expansion.
        if recipients >= 6 and (receiver or event.get("tags")):
            add(
                "broad_mail",
                "behavioral",
                "At least six recipients and an external destination or policy keyword.",
                {
                    "recipients": recipients,
                    "external_domains": receiver,
                    "tags": event.get("tags"),
                },
            )
        if event.get("self_send_flag") and attachments and receiver:
            add(
                "self_external",
                "behavioral",
                "An external recipient uses the sender’s local-part spelling and an attachment is present.",
                receiver,
            )
        if not reasons and lookup is None:
            return None
        linked_actor = suspected or actor
        return inspection(
            config,
            reasons,
            id=event["id"],
            source="cert",
            ad_status="departed_member"
            if directory.get(actor, {}).get("leaver")
            else "verified_member",
            synthetic=False,
            ts=event["ts"],
            sender=actor,
            display_name=directory.get(actor, {}).get("display_name"),
            recipients_preview=(event.get("recipient_domains") or "").split(",")[:8]
            if receiver
            else [],
            subject=None,
            auth_status="not_present_in_source",
            linked_actor=linked_actor,
            target_actor=actor if related else None,
            suspected_actor=suspected,
            suspected_actor_name=suspect_name,
            linked_case_url="/?" + urlencode({"actor": linked_actor, "day": day})
            if directory.get(linked_actor, {}).get("in_scored_cohort", True)
            else None,
            headers={"auth": dict.fromkeys(AUTH, "not_present_in_source")},
            lookalikes=matches,
            attachment_count=attachments,
            recipient_count=event.get("email_to_count"),
            workstation=event["pc"],
        )

    if lookup is not None:
        event = evidence_events(conn, [{"refs": [["email", lookup]]}]).get(
            ("email", lookup)
        )
        if event is None:
            return None
        event = dict(event)
        domains = external_domains(event.get("recipient_domains"))
        if domains and event.get("attachments"):
            seen = {
                d
                for row in conn.execute(
                    "select recipient_domains from events where source='email' and actor=? and ts<?",
                    (event["actor"], event["ts"]),
                )
                for d in external_domains(row[0])
            }
            domains = [d for d in domains if d not in seen]
        return classify(event, domains)
    results = []
    # Include external messages without attachments when recording first observations.
    # The ORDER BY keeps "first" strictly causal down to the source timestamp.
    candidates = conn.execute("""
        select id,actor,ts,pc,recipient_domains,attachments,email_to_count,self_send_flag,tags
        from events where source='email' and (detail not like 'Internal%' or (email_to_count>=6 and tags<>''))
        order by actor,ts,id
    """)
    known = defaultdict(dict)
    visited = set()
    for row in candidates:
        event = dict(row)
        domains = external_domains(event["recipient_domains"])
        history = known[event["actor"]]
        ts = event["ts"]
        fresh = [d for d in domains if history.setdefault(d, ts) == ts]
        flag = classify(event, fresh)
        if flag:
            results.append(flag)
        if event["id"] in links:
            visited.add(event["id"])
    linked_refs = [{"refs": [["email", ident] for ident in links.keys() - visited]}]
    for event in evidence_events(conn, linked_refs).values():
        flag = classify(event, [])
        if flag:
            results.append(flag)
    return sorted(results, key=lambda flag: (-flag["raw_score"], flag["id"]))[:200]


class Catalog:
    def __init__(self, conn, policy, profiles=None):
        self.directory = profiles or (identities(conn) if conn is not None else {})
        self.flags = scan(conn, policy, self.directory) if conn is not None else []
        self.by_actor = defaultdict(list)
        for flag in self.flags:
            related = {flag["sender"], flag["target_actor"], flag["suspected_actor"]}
            for reason in flag["reasons"]:
                if reason["code"] == "cross_account":
                    related.update(reason["evidence"]["suspected_actors"])
            for actor in related - {None}:
                self.by_actor[actor].append(flag)

    def get_actor_email_alerts(self, actor):
        return self.by_actor.get(actor, [])
