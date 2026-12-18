"""Drop-in sidecar demo: protecting a host app with SentinelClient and @ts.protect."""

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

ts = SentinelClient(
    base_url=sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
)


@ts.protect(
    actor_param="user_id",
    resource_param="doc_id",
    action="download_confidential",
    owner_resolver=lambda doc_id: VAULT.get(doc_id, {}).get("owner"),
)
def download_contract(user_id: str, doc_id: str) -> str:
    return f"SERVED {VAULT[doc_id]['title']}: {VAULT[doc_id]['secret']}"


def _print_result(label: str, detail: str, fn) -> None:
    print(f"\n[{label}] {detail}")
    try:
        print("  ALLOWED ->", fn())
    except SentinelError as blocked:
        print(
            f"  BLOCKED ({blocked.decision.get('decision')}) -> {blocked.reason}"
            f" [alert={blocked.alert_id}]"
        )


def main() -> None:
    for label, user_id, doc_id in [
        ("1. Authorized owner read", "FBA0348", "DOC-EXEC-2026"),
        ("2. Cross-owner BOLA/IDOR attempt", "JLM0364", "DOC-EXEC-2026"),
        ("3. Routine own-document read", "JLM0364", "DOC-INFRA-101"),
    ]:
        _print_result(
            label,
            f"user={user_id} doc={doc_id}",
            lambda u=user_id, d=doc_id: download_contract(user_id=u, doc_id=d),
        )

    _print_result(
        "4. Bulk export without MFA (48 MB)",
        "user=FBA0348 endpoint=/api/v1/export/customers.csv",
        lambda: ts.authorize(
            actor="FBA0348",
            endpoint="/api/v1/export/customers.csv",
            action="export",
            response_bytes=48 * 1_048_576,
            mfa_verified=False,
            synthetic=True,
        )["decision"],
    )

    _print_result(
        "5a. Treasury transfer without dual approval",
        "user=FBA0348 endpoint=/api/v1/treasury/transfer",
        lambda: ts.authorize(
            actor="FBA0348",
            endpoint="/api/v1/treasury/transfer",
            action="transfer",
            method="POST",
            mfa_verified=True,
            synthetic=True,
        )["decision"],
    )

    _print_result(
        "5b. Treasury transfer with active privileged second approver",
        "user=FBA0348 second_approver=AMM0014",
        lambda: ts.authorize(
            actor="FBA0348",
            endpoint="/api/v1/treasury/transfer",
            action="transfer",
            method="POST",
            mfa_verified=True,
            second_approver="AMM0014",
            synthetic=True,
        )["decision"],
    )


if __name__ == "__main__":
    main()
