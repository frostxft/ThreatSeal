"""Raw HTTP parsing, static HTTP inspection, and unified API event scoring."""

import re
from urllib.parse import urlencode

from .bola import check_bola, is_id_segment
from .file_hash import check_file_hash, normalize_hash
from .fingerprint import check_fingerprint
from .models import ApiEvent, parse_ts, utc_now_iso
from .policy import ApiSecPolicy

_SUSPICIOUS_PATH_SEGMENTS = frozenset(
    {
        "admin",
        "export",
        "debug",
        "internal",
        "backup",
        "backups",
        "dump",
        "actuator",
        "swagger",
        "graphql",
        "metrics",
        "secrets",
        "secret",
        "keys",
        "config",
        "env",
        "passwd",
        "shadow",
        "console",
        "phpinfo",
        "impersonate",
    }
)
_SUSPICIOUS_PATH_PATTERNS = (
    re.compile(r"(?:^|/)\.(?:env|git|htpasswd|aws)(?:/|$)", re.IGNORECASE),
    re.compile(r"\.\.(?:/|\\|%2f|%5c)", re.IGNORECASE),
    re.compile(r"/etc/passwd", re.IGNORECASE),
)
_SUSPICIOUS_QUERY_PATTERNS = (
    ("path_traversal", re.compile(r"(?:\.\.|%2e%2e)(?:/|\\|%2f|%5c)", re.IGNORECASE)),
    (
        "sqli_keyword",
        re.compile(
            r"(?:union\s+(?:all\s+)?select|(?:'|%27)\s*or\s+['\d]|\b1\s*=\s*1\b|;--|\bdrop\s+table\b|\binformation_schema\b)",
            re.IGNORECASE,
        ),
    ),
    ("xss_tag", re.compile(r"(?:<\s*script|%3c\s*script|javascript:)", re.IGNORECASE)),
    (
        "privileged_param",
        re.compile(
            r"(?:^|&)(?:admin|debug|all|dump|export|raw|include_deleted)=(?:1|true|yes)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "excessive_limit",
        re.compile(
            r"(?:^|&)(?:limit|page_size|per_page|count)=([1-9]\d{3,})\b", re.IGNORECASE
        ),
    ),
)
_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|nmap|nuclei|ffuf|gobuster|dirbuster|wpscan|burpsuite|zaproxy|"
    r"masscan|hydra|wfuzz|acunetix|nessus|openvas|feroxbuster|commix|metasploit|"
    r"havij|w3af|jaeles|dalfox)\b",
    re.IGNORECASE,
)
_UNSAFE_METHODS = frozenset({"DELETE", "PUT", "PATCH", "TRACE", "CONNECT"})
_METHOD_RE = re.compile(r"^[A-Za-z]{3,16}$")

_PLAIN_TITLES: dict[str, str] = {
    "bola_owner_mismatch": "Accessed another employee's record",
    "bola_cross_tenant": "Accessed data belonging to another organization",
    "bola_enumeration": "Rapidly looked up many different records",
    "bola_sequential_ids": "Stepped through record IDs in sequence",
    "bola_403_to_200": "Succeeded after repeated access-denied attempts",
    "fingerprint_new_device": "Signed in from an unrecognized device",
    "fingerprint_changed": "Switched devices mid-session",
    "fingerprint_shared_device": "Shared the same device with another account",
    "sensitive_file_hash": "Downloaded or transferred a protected file",
    "sensitive_file_renamed": "Protected file was renamed before transfer",
    "http_suspicious_endpoint": "Requested a sensitive administrative or export path",
    "http_suspicious_query": "Request included suspicious query parameters",
    "http_scanner_ua": "Automated security scanner user agent detected",
    "http_unsafe_method": "Used a data-modifying or risky HTTP method",
}


def _actor_label(actor: str | None, directory: dict | None) -> str:
    if not actor:
        return "An unknown user"
    if directory:
        name = (directory.get(actor) or {}).get("display_name")
        if name:
            return f"{name} ({actor})"
    return actor


def _plain_summary(
    code: str, explanation: str, evidence: dict, directory: dict | None
) -> str:
    actor = _actor_label(evidence.get("actor"), directory)
    if code == "bola_owner_mismatch":
        caller = _actor_label(evidence.get("token_owner"), directory)
        owner = _actor_label(evidence.get("object_owner"), directory)
        target = evidence.get("object_id") or evidence.get("endpoint") or "a record"
        return (
            f"{caller} requested {target}, which belongs to {owner}. "
            "This may indicate missing object-level permission checks or misuse of another account's ID."
        )
    if code == "bola_cross_tenant":
        return (
            f"{actor} (tenant {evidence.get('tenant_id')}) accessed a record owned by "
            f"tenant {evidence.get('object_tenant_id')}."
        )
    if code == "bola_enumeration":
        count = evidence.get("unique_count")
        window = evidence.get("window_seconds")
        return (
            f"{actor} requested {count} distinct records within {window} seconds, "
            "which is much faster than normal browsing and resembles automated scraping."
        )
    if code == "bola_sequential_ids":
        seq = evidence.get("sequence") or []
        span = f"{seq[0]} through {seq[-1]}" if len(seq) >= 2 else "consecutive IDs"
        return (
            f"{actor} queried {len(seq)} numbered records in a row ({span}), "
            "a common pattern when probing for other users' data."
        )
    if code == "bola_403_to_200":
        denied = evidence.get("denied_count")
        prefix = evidence.get("endpoint_prefix")
        return (
            f"{actor} was blocked {denied} times on {prefix} and then received a successful response. "
            "Review whether the caller bypassed an authorization check or stumbled onto an unprotected record."
        )
    if code == "fingerprint_new_device":
        fp = evidence.get("device_fingerprint")
        return f"{actor} made a request from a device ({fp}) not previously seen for this account."
    if code == "fingerprint_changed":
        prev = evidence.get("previous_fingerprint")
        curr = evidence.get("current_fingerprint")
        elapsed = evidence.get("elapsed_seconds")
        return (
            f"{actor}'s active session switched from device {prev} to {curr} in {elapsed} seconds, "
            "which can indicate a stolen or replayed session token."
        )
    if code == "fingerprint_shared_device":
        others = ", ".join(
            _actor_label(other, directory) for other in evidence.get("other_actors", [])
        )
        return (
            f"{actor} used the exact same device fingerprint recently seen for {others}. "
            "Verify whether this is a shared workstation or compromised credentials."
        )
    if code == "sensitive_file_hash":
        name = evidence.get("registered_name") or "a registered file"
        classification = evidence.get("classification") or "sensitive"
        owner = (
            _actor_label(evidence.get("owner"), directory)
            if evidence.get("owner")
            else "the organization"
        )
        return f"The file's SHA-256 fingerprint matches {classification} file {name} (owned by {owner})."
    if code == "sensitive_file_renamed":
        reg = evidence.get("registered_name")
        obs = evidence.get("observed_name")
        return (
            f"The file was transferred as {obs}, even though its contents match {reg}. "
            "Renaming protected files is commonly used to evade simple filename monitoring."
        )
    if code == "http_suspicious_endpoint":
        return (
            f"{actor} accessed {evidence.get('endpoint')}, which points to a privileged, "
            "diagnostic, or bulk-export route."
        )
    if code == "http_suspicious_query":
        return (
            f"{actor}'s request contained query parameters commonly associated with probing, "
            "injection, or bulk data extraction."
        )
    if code == "http_scanner_ua":
        return (
            f"The request identified itself as {evidence.get('user_agent')}, "
            "a known automated scanning or testing tool."
        )
    if code == "http_unsafe_method":
        return (
            f"{actor} sent a {evidence.get('method')} request to {evidence.get('endpoint')}, "
            "which can alter, delete, or probe server state."
        )
    return explanation


def _collector(policy: ApiSecPolicy, directory: dict | None):
    reasons: dict[str, dict] = {}

    def add(code: str, category: str, explanation: str, evidence: dict) -> None:
        points = policy.weights.get(code, 0)
        if points and code not in reasons:
            severity = "high" if points >= 35 else "medium" if points >= 15 else "low"
            reasons[code] = {
                "code": code,
                "category": category,
                "points": points,
                "severity": severity,
                "plain_title": _PLAIN_TITLES.get(
                    code, code.replace("_", " ").capitalize()
                ),
                "plain_summary": _plain_summary(code, explanation, evidence, directory),
                "explanation": explanation,
                "evidence": evidence,
            }

    return reasons, add


def parse_raw_http(raw: str) -> ApiEvent:
    """Parse a raw HTTP/1.1 request snippet into an ApiEvent."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Raw HTTP request cannot be empty")

    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start >= len(lines):
        raise ValueError("Raw HTTP request is missing a request line")

    request_line = lines[start].strip()
    parts = request_line.split()
    if len(parts) not in (2, 3):
        raise ValueError(
            "Malformed HTTP request line; expected 'METHOD /path HTTP/1.1'"
        )
    method, endpoint = parts[0], parts[1]
    if not _METHOD_RE.match(method):
        raise ValueError(f"Invalid HTTP method: {method!r}")
    if not endpoint.startswith(("/", "http://", "https://")):
        raise ValueError(f"Invalid HTTP request target: {endpoint!r}")
    if len(parts) == 3 and not parts[2].upper().startswith("HTTP/"):
        raise ValueError(f"Invalid HTTP version token: {parts[2]!r}")

    headers: dict[str, str] = {}
    for line in lines[start + 1 :]:
        if not line.strip():
            break
        if ":" not in line:
            raise ValueError(f"Malformed HTTP header line: {line!r}")
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if not key:
            raise ValueError("HTTP header name cannot be empty")
        headers[key] = value.strip()

    status = 200
    raw_status = headers.get("x-status")
    if raw_status:
        try:
            status = int(raw_status)
        except ValueError as exc:
            raise ValueError(f"Invalid X-Status header: {raw_status!r}") from exc

    ts = headers.get("x-timestamp") or utc_now_iso()
    parse_ts(ts)

    object_id = headers.get("x-object-id") or None
    if object_id is None:
        path = endpoint.split("?", 1)[0].rstrip("/")
        if path:
            trailing = path.split("/")[-1]
            if is_id_segment(trailing):
                object_id = trailing

    forwarded = headers.get("x-forwarded-for")
    source_ip = forwarded.split(",", 1)[0].strip() if forwarded else None

    return ApiEvent(
        ts=ts,
        actor=headers.get("x-actor") or "unknown",
        method=method.upper(),
        endpoint=endpoint,
        object_id=object_id,
        token_owner=headers.get("x-token-owner") or None,
        object_owner=headers.get("x-object-owner") or None,
        status=status,
        device_fingerprint=headers.get("x-device-fingerprint") or None,
        file_hash=headers.get("x-file-hash") or None,
        file_name=headers.get("x-file-name") or None,
        source_ip=source_ip or None,
        user_agent=headers.get("user-agent") or None,
        tenant_id=headers.get("x-tenant-id") or None,
        object_tenant_id=headers.get("x-object-tenant-id") or None,
        raw_http=raw.strip(),
        synthetic=False,
    )


def format_raw_http(event: ApiEvent) -> str:
    """Render a clean HTTP/1.1 text preview for an ApiEvent."""
    if event.raw_http is not None:
        return event.raw_http
    lines = [
        f"{event.method} {event.endpoint} HTTP/1.1",
        "Host: api.dtaa.internal",
        f"X-Actor: {event.actor}",
    ]
    optional_headers = (
        ("X-Token-Owner", event.token_owner),
        ("X-Object-Owner", event.object_owner),
        ("X-Object-Id", event.object_id),
        ("X-Tenant-Id", event.tenant_id),
        ("X-Object-Tenant-Id", event.object_tenant_id),
        ("X-Device-Fingerprint", event.device_fingerprint),
        ("X-File-Hash", event.file_hash),
        ("X-File-Name", event.file_name),
        ("X-Status", str(event.status) if event.status != 200 else None),
        ("X-Forwarded-For", event.source_ip),
        ("User-Agent", event.user_agent),
    )
    for header, value in optional_headers:
        if value is not None and value != "":
            lines.append(f"{header}: {value}")
    return "\n".join(lines)


def _check_static_http(event: ApiEvent, add) -> None:
    path, _, query = event.endpoint.partition("?")
    segments = [seg.lower() for seg in path.split("/") if seg]
    matched_segments = sorted(
        seg for seg in segments if seg in _SUSPICIOUS_PATH_SEGMENTS
    )
    matched_patterns = [
        pat.pattern for pat in _SUSPICIOUS_PATH_PATTERNS if pat.search(path)
    ]
    if matched_segments or matched_patterns:
        add(
            "http_suspicious_endpoint",
            "http",
            f"Endpoint {path} matches sensitive path indicators.",
            {
                "actor": event.actor,
                "endpoint": event.endpoint,
                "matched_segments": matched_segments,
                "matched_patterns": matched_patterns,
            },
        )

    if query:
        query_hits = [
            label for label, pat in _SUSPICIOUS_QUERY_PATTERNS if pat.search(query)
        ]
        if query_hits:
            add(
                "http_suspicious_query",
                "http",
                f"Query string on {path} triggered: {', '.join(query_hits)}.",
                {
                    "actor": event.actor,
                    "endpoint": event.endpoint,
                    "query": query,
                    "indicators": query_hits,
                },
            )

    if event.user_agent:
        ua_match = _SCANNER_UA_RE.search(event.user_agent)
        if ua_match:
            add(
                "http_scanner_ua",
                "http",
                f"User-Agent matches known scanner signature ({ua_match.group(0)}).",
                {
                    "actor": event.actor,
                    "user_agent": event.user_agent,
                    "signature": ua_match.group(0).lower(),
                },
            )

    if event.method in _UNSAFE_METHODS:
        add(
            "http_unsafe_method",
            "http",
            f"Request used unsafe or state-modifying HTTP method {event.method}.",
            {
                "actor": event.actor,
                "method": event.method,
                "endpoint": event.endpoint,
            },
        )


def analyze_event(
    event: ApiEvent,
    history: list[dict],
    policy: ApiSecPolicy,
    registry: dict[str, dict],
    directory: dict,
) -> dict:
    """Run all API security detectors and return an explainable alert record."""
    reasons, add = _collector(policy, directory)
    check_bola(event, history, policy, add)
    check_fingerprint(event, history, policy, add)
    matched_file = check_file_hash(event, registry, policy, add)
    _check_static_http(event, add)

    ordered = sorted(
        reasons.values(), key=lambda reason: (-reason["points"], reason["code"])
    )
    raw_score = sum(reason["points"] for reason in ordered)
    score = min(raw_score, 100)
    thresholds = policy.verdict_thresholds
    verdict = (
        "high"
        if raw_score >= thresholds["high"]
        else "medium"
        if raw_score >= thresholds["medium"]
        else "low"
    )

    display_name = (directory or {}).get(event.actor, {}).get("display_name")
    linked_actor = event.actor if event.actor and event.actor != "unknown" else None
    linked_case_url = (
        "/?" + urlencode({"actor": linked_actor, "day": event.ts[:10]})
        if linked_actor and directory and linked_actor in directory
        else None
    )

    return {
        "id": f"api-{event.id}",
        "event_id": event.id,
        "ts": event.ts,
        "actor": event.actor,
        "display_name": display_name,
        "method": event.method,
        "endpoint": event.endpoint,
        "object_id": event.object_id,
        "status": event.status,
        "device_fingerprint": event.device_fingerprint,
        "file_hash": normalize_hash(event.file_hash) or event.file_hash,
        "file_name": event.file_name,
        "matched_file": matched_file,
        "raw_http": format_raw_http(event),
        "synthetic": event.synthetic,
        "scenario": event.scenario,
        "score": score,
        "raw_score": raw_score,
        "verdict": verdict,
        "categories": sorted({reason["category"] for reason in ordered}),
        "top_reason": ordered[0]["plain_title"] if ordered else None,
        "reasons": ordered,
        "linked_actor": linked_actor,
        "linked_case_url": linked_case_url,
    }
