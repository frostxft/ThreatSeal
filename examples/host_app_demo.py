"""Drop-in sidecar demo: protecting a host vault function with @ts.protect."""

import sys

from backend.sentinel_sdk import SentinelClient, SentinelError

VAULT = {
    "DOC-EXEC-2026": {
        "owner": "FBA0348",
        "title": "Q4 Executive Compensation",
        "secret": "CONFIDENTIAL_PAYROLL_ROWS",
    },
    "DOC-INFRA-101": {
        "owner": "JLM0364",
        "title": "Server Patch Checklist",
        "secret": "ROUTINE_PATCH_NOTES",
    },
}

ts = SentinelClient(base_url=sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080")


@ts.protect(
    actor_param="user_id",
    resource_param="doc_id",
    action="download_confidential",
    owner_resolver=lambda doc_id: VAULT.get(doc_id, {}).get("owner"),
)
def download_contract(user_id: str, doc_id: str) -> str:
    return f"SERVED {VAULT[doc_id]['title']}: {VAULT[doc_id]['secret']}"


def main() -> None:
    for label, user_id, doc_id in [
        ("1. Authorized owner read", "FBA0348", "DOC-EXEC-2026"),
        ("2. Cross-owner BOLA/IDOR attempt", "JLM0364", "DOC-EXEC-2026"),
        ("3. Routine own-document read", "JLM0364", "DOC-INFRA-101"),
    ]:
        print(f"\n[{label}] user={user_id} doc={doc_id}")
        try:
            print("  ALLOWED ->", download_contract(user_id=user_id, doc_id=doc_id))
        except SentinelError as blocked:
            print(
                f"  BLOCKED ({blocked.decision.get('decision')}) -> {blocked.reason}"
                f" [alert={blocked.alert_id}]"
            )


if __name__ == "__main__":
    main()
