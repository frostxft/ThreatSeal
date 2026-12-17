"""Drop-in Python sidecar client for ThreatSeal pre-flight authorization."""

from __future__ import annotations

import inspect
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from functools import wraps
from typing import Any


class SentinelError(PermissionError):
    """Raised when ThreatSeal blocks an action mid-flight."""

    def __init__(self, decision: dict[str, Any]):
        self.decision = decision
        self.alert_id = decision.get("alert_id")
        self.reason = decision.get("reason") or "Blocked by ThreatSeal policy"
        super().__init__(self.reason)


class SentinelClient:
    """Thin zero-dependency client for ThreatSeal's POST /v1/authorize endpoint."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        timeout: float = 2.0,
        fail_open: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.fail_open = fail_open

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
        file_hash: str | None = None,
        file_name: str | None = None,
        tenant_id: str | None = None,
        object_tenant_id: str | None = None,
        synthetic: bool = False,
        record: bool = True,
    ) -> dict[str, Any]:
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
                "file_hash": file_hash,
                "file_name": file_name,
                "tenant_id": tenant_id,
                "object_tenant_id": object_tenant_id,
                "synthetic": synthetic,
                "record": record,
            }.items()
            if v is not None
        }
        req = urllib.request.Request(
            f"{self.base_url}/v1/authorize",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                decision = json.loads(resp.read().decode("utf-8"))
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
        endpoint_prefix: str = "/api/v1/vault",
        owner_resolver: Callable[[Any], str | None] | None = None,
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
                object_owner = owner_resolver(resource) if owner_resolver else None
                endpoint = (
                    f"{endpoint_prefix}/{object_id}" if object_id else endpoint_prefix
                )
                self.authorize(
                    actor=actor,
                    action=action,
                    endpoint=endpoint,
                    object_id=object_id,
                    object_owner=object_owner,
                    synthetic=True,
                )
                return fn(*args, **kwargs)

            return wrapper

        return decorator
