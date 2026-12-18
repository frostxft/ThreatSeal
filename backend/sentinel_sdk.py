"""Drop-in Python sidecar client for ThreatSeal pre-flight authorization and checks."""

from __future__ import annotations

import hashlib
import inspect
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Any


class SentinelError(PermissionError):
    """Raised when ThreatSeal blocks an action mid-flight."""

    def __init__(self, decision: dict[str, Any]):
        self.decision = decision
        self.alert_id = decision.get("alert_id")
        self.reason = decision.get("reason") or "Blocked by ThreatSeal policy"
        super().__init__(self.reason)


class SentinelAPIError(RuntimeError):
    """Raised when a ThreatSeal HTTP endpoint returns an error status."""

    def __init__(self, status: int, detail: Any):
        self.status = status
        self.detail = detail
        super().__init__(f"ThreatSeal API error {status}: {detail}")


def hash_bytes(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def hash_file(path: str | Path, *, chunk_size: int = 65_536) -> str:
    """Return the lowercase SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


class SentinelClient:
    """Thin zero-dependency client for ThreatSeal's sidecar HTTP API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        timeout: float = 2.0,
        fail_open: bool = False,
        *,
        api_key: str | None = None,
        admin_actor: str | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.fail_open = fail_open
        self.api_key = api_key
        self.admin_actor = admin_actor

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> Any:
        req_headers = dict(headers or {})
        if self.api_key:
            req_headers.setdefault("X-Sentinel-Key", self.api_key)
        data: bytes | None = None
        if body is not None:
            req_headers.setdefault("Content-Type", "application/json")
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail: Any = exc.reason
            try:
                err_raw = exc.read().decode("utf-8")
                parsed = json.loads(err_raw) if err_raw else {}
                detail = (
                    parsed.get("detail", parsed) if isinstance(parsed, dict) else parsed
                )
            except (OSError, UnicodeDecodeError, ValueError):
                pass
            raise SentinelAPIError(exc.code, detail) from exc

    def _admin_headers(self, admin_actor: str | None) -> dict[str, str]:
        actor = admin_actor if admin_actor is not None else self.admin_actor
        return {"X-Admin-Actor": actor} if actor else {}

    def authorize(
        self,
        *,
        actor: str,
        endpoint: str,
        action: str = "read",
        method: str = "GET",
        object_id: str | None = None,
        token_owner: str | None = None,
        object_owner: str | None = None,
        device_fingerprint: str | None = None,
        pc: str | None = None,
        response_bytes: int | None = None,
        mfa_verified: bool | None = None,
        payload_sha256: str | None = None,
        expected_payload_sha256: str | None = None,
        second_approver: str | None = None,
        strict_ad_lifecycle: bool | None = None,
        file_hash: str | None = None,
        file_name: str | None = None,
        tenant_id: str | None = None,
        object_tenant_id: str | None = None,
        source_ip: str | None = None,
        user_agent: str | None = None,
        synthetic: bool = False,
        record: bool = True,
    ) -> dict[str, Any]:
        """Run a pre-flight policy check via POST /v1/authorize."""
        payload = {
            k: v
            for k, v in {
                "actor": actor,
                "action": action,
                "endpoint": endpoint,
                "method": method,
                "object_id": object_id,
                "token_owner": token_owner,
                "object_owner": object_owner,
                "device_fingerprint": device_fingerprint,
                "pc": pc,
                "response_bytes": response_bytes,
                "mfa_verified": mfa_verified,
                "payload_sha256": payload_sha256,
                "expected_payload_sha256": expected_payload_sha256,
                "second_approver": second_approver,
                "strict_ad_lifecycle": strict_ad_lifecycle,
                "file_hash": file_hash,
                "file_name": file_name,
                "tenant_id": tenant_id,
                "object_tenant_id": object_tenant_id,
                "source_ip": source_ip,
                "user_agent": user_agent,
                "synthetic": synthetic,
                "record": record,
            }.items()
            if v is not None
        }
        try:
            decision = self._request("POST", "/v1/authorize", payload)
        except (urllib.error.URLError, TimeoutError) as exc:
            if self.fail_open:
                return {"allowed": True, "decision": "fail_open", "reason": str(exc)}
            raise SentinelError(
                {"allowed": False, "decision": "unreachable", "reason": str(exc)}
            ) from exc

        if not decision.get("allowed", False):
            raise SentinelError(decision)
        return decision

    def protect(
        self,
        *,
        actor_param: str = "user_id",
        resource_param: str = "doc_id",
        action: str = "read",
        method: str = "GET",
        endpoint_prefix: str = "/api/v1/vault",
        owner_resolver: Callable[[Any], str | None] | None = None,
        pc_resolver: Callable[[Any], str | None] | None = None,
        size_resolver: Callable[[Any], int | None] | None = None,
        mfa_resolver: Callable[[Any], bool | None] | None = None,
        file_hash_resolver: Callable[[Any], str | None] | None = None,
        approver_resolver: Callable[[Any], str | None] | None = None,
        strict_ad_lifecycle: bool = False,
        synthetic: bool = True,
    ):
        """Decorator that enforces POST /v1/authorize before running a function."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(fn)

            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                actor = str(bound.arguments[actor_param])
                resource = bound.arguments.get(resource_param)
                object_id = str(resource) if resource is not None else None
                endpoint = (
                    f"{endpoint_prefix}/{object_id}" if object_id else endpoint_prefix
                )
                self.authorize(
                    actor=actor,
                    action=action,
                    method=method,
                    endpoint=endpoint,
                    object_id=object_id,
                    object_owner=owner_resolver(resource) if owner_resolver else None,
                    pc=pc_resolver(resource) if pc_resolver else None,
                    response_bytes=size_resolver(resource) if size_resolver else None,
                    mfa_verified=mfa_resolver(resource) if mfa_resolver else None,
                    file_hash=(
                        file_hash_resolver(resource) if file_hash_resolver else None
                    ),
                    second_approver=(
                        approver_resolver(resource) if approver_resolver else None
                    ),
                    strict_ad_lifecycle=strict_ad_lifecycle,
                    synthetic=synthetic,
                )
                return fn(*args, **kwargs)

            return wrapper

        return decorator

    def ingest_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Submit a batch of API events to POST /v1/api-sec/ingest."""
        return self._request("POST", "/v1/api-sec/ingest", {"events": events})

    def analyze_email(
        self,
        *,
        raw_eml: str | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Analyze a raw RFC 822 message or structured email via POST /v1/email/analyze."""
        payload = dict(fields)
        if raw_eml is not None:
            payload["raw_eml"] = raw_eml
        return self._request("POST", "/v1/email/analyze", payload)

    def check_file_hash(
        self,
        *,
        sha256: str | None = None,
        content_text: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Check a SHA-256 digest or text against POST /v1/api-sec/hashes/check."""
        payload = {
            k: v
            for k, v in {
                "sha256": sha256,
                "content_text": content_text,
                "file_name": file_name,
            }.items()
            if v is not None
        }
        return self._request("POST", "/v1/api-sec/hashes/check", payload)

    def quarantine_status(self, actor: str) -> dict[str, Any]:
        """Fetch live quarantine status and history for an actor."""
        quoted = urllib.parse.quote(actor, safe="")
        return self._request("GET", f"/v1/api-sec/quarantine/{quoted}")

    def quarantine(
        self,
        actor: str,
        reason: str = "Quarantined via SDK",
        *,
        admin_actor: str | None = None,
    ) -> dict[str, Any]:
        """Quarantine an actor with optional admin attribution."""
        quoted = urllib.parse.quote(actor, safe="")
        return self._request(
            "POST",
            f"/v1/api-sec/quarantine/{quoted}",
            {"reason": reason},
            headers=self._admin_headers(admin_actor),
        )

    def release_quarantine(
        self,
        actor: str,
        *,
        admin_actor: str | None = None,
    ) -> dict[str, Any]:
        """Release an actor from quarantine with optional admin attribution."""
        quoted = urllib.parse.quote(actor, safe="")
        return self._request(
            "DELETE",
            f"/v1/api-sec/quarantine/{quoted}",
            headers=self._admin_headers(admin_actor),
        )

    def get_user(self, actor: str) -> dict[str, Any]:
        """Look up an AD/LDAP directory profile via GET /v1/directory/{actor}."""
        quoted = urllib.parse.quote(actor, safe="")
        return self._request("GET", f"/v1/directory/{quoted}")

    def verify_exports(self, *, expected_head: str | None = None) -> dict[str, Any]:
        """Verify the SHA-256 hash chain in exports.log."""
        path = "/v1/exports/verify"
        if expected_head is not None:
            query = urllib.parse.urlencode({"expected_head": expected_head})
            path = f"{path}?{query}"
        return self._request("GET", path)

    def list_branches(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/comms/branches")

    def send_secure_message(
        self,
        from_branch: str,
        to_branch: str,
        sender_actor: str,
        subject: str,
        body: str,
        *,
        strict_ad_lifecycle: bool = False,
        simulate_tamper: bool = False,
        simulate_rogue: bool = False,
    ) -> dict[str, Any]:
        """Ask the trusted local server to seal a message."""
        return self._request(
            "POST",
            "/v1/comms/send",
            {
                "from_branch": from_branch,
                "to_branch": to_branch,
                "sender_actor": sender_actor,
                "subject": subject,
                "body": body,
                "strict_ad_lifecycle": strict_ad_lifecycle,
                "simulate_tamper": simulate_tamper,
                "simulate_rogue": simulate_rogue,
            },
        )

    def list_secure_messages(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/comms/messages")

    def decrypt_secure_message(self, msg_id: str, as_branch: str) -> dict[str, str]:
        quoted = urllib.parse.quote(msg_id, safe="")
        return self._request(
            "POST", f"/v1/comms/messages/{quoted}/decrypt", {"as_branch": as_branch}
        )

    def list_vault_docs(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/vault/docs")

    def upload_vault_doc(
        self,
        title: str,
        file_name: str,
        content_text: str,
        classification: str,
        owner_actor: str,
        *,
        home_branch: str = "CORPORATE",
        allowed_actors: list[str] | None = None,
        allowed_roles: list[str] | None = None,
        require_dual_approval: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/vault/docs",
            {
                "title": title,
                "file_name": file_name,
                "content_text": content_text,
                "classification": classification,
                "owner_actor": owner_actor,
                "home_branch": home_branch,
                "allowed_actors": allowed_actors or [],
                "allowed_roles": allowed_roles or [],
                "require_dual_approval": require_dual_approval,
            },
            headers=self._admin_headers(None),
        )

    def open_vault_doc(
        self,
        doc_id: str,
        actor: str,
        *,
        mfa_verified: bool = False,
        second_approver: str | None = None,
        strict_ad_lifecycle: bool = False,
        pc: str | None = None,
        simulate_tamper: bool = False,
    ) -> dict[str, Any]:
        key = urllib.parse.quote(doc_id, safe="")
        return self._request(
            "POST",
            f"/v1/vault/docs/{key}/open",
            {
                "actor": actor,
                "mfa_verified": mfa_verified,
                "second_approver": second_approver,
                "strict_ad_lifecycle": strict_ad_lifecycle,
                "pc": pc,
                "simulate_tamper": simulate_tamper,
            },
            headers=self._admin_headers(None),
        )

    def verify_audit(self) -> dict[str, Any]:
        return self._request("GET", "/v1/audit/verify")
