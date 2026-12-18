"""Historical LDAP profiles. Snapshot-derived data lives for one app lifespan."""

from collections import Counter
from typing import Literal
from urllib.parse import urlencode

from fastapi import HTTPException, Query

from .cases import table_exists
from .presentation import identities


def privileged(role):
    return any(
        word in (role or "").casefold()
        for word in (
            "itadmin",
            "director",
            "manager",
            "vp",
            "ceo",
            "president",
            "supervisor",
            "chiefengineer",
        )
    )


def load_directory(conn, ranking):
    names = identities(conn)
    pcs = {}
    owners = Counter()
    if table_exists(conn, "owners"):
        for actor, pc, _ in conn.execute(
            "select actor,pc,count(*) n from owners group by actor,pc order by n desc,pc"
        ):
            pcs.setdefault(actor, pc)
            owners[pc] += 1
    profiles = {}
    if names:
        for row in conn.execute("select * from users"):
            user = dict(row)
            actor = user["actor"]
            info = names[actor]
            name = info["display_name"]
            case = ranking.get(actor)
            left = bool(user.get("leaver"))
            profiles[actor] = dict(
                actor=actor,
                **info,
                email=".".join(name.split()) + "@dtaa.com" if name else None,
                team=user.get("team"),
                supervisor=user.get("supervisor"),
                supervisor_name=names.get(user.get("supervisor"), {}).get(
                    "display_name"
                ),
                usual_pc=pcs.get(actor),
                first_month=user.get("first_month"),
                last_seen_month=user.get("last_seen_month"),
                leaver=left,
                status="departed" if left else "active",
                quarantined=False,
                privilege="privileged" if privileged(info["role"]) else "standard",
                in_scored_cohort=bool(case),
                peak_score=case["score"] if case else None,
                linked_case_url="/?"
                + urlencode({"actor": actor, "day": case["peak_day"]})
                if case
                else None,
            )
    return profiles, {pc for pc, n in owners.items() if n >= 3}


def register_directory(app, quarantine):
    def profiles():
        blocked = {r["actor"] for r in quarantine()}
        for actor, user in app.state.profiles.items():
            yield (
                {**user, "quarantined": True, "status": "quarantined"}
                if actor in blocked
                else user
            )

    @app.get("/v1/directory", tags=["Directory"])
    def search(
        q: str = "",
        role: str = "",
        status: Literal["", "active", "departed", "quarantined", "privileged"] = "",
        limit: int = Query(150, ge=1, le=1000),
    ):
        users = list(profiles())
        counts = Counter(u["status"] for u in users)
        summary = {
            "total": len(users),
            "active": counts["active"],
            "departed": counts["departed"],
            "quarantined": counts["quarantined"],
            "privileged": sum(u["privilege"] == "privileged" for u in users),
            "roles": sorted({u["role"] for u in users if u["role"]}),
        }
        matches = [
            u
            for u in users
            if (not role or u["role"] == role)
            and (not status or status in (u["status"], u["privilege"]))
            and q.strip().casefold()
            in " ".join(
                u[k] or ""
                for k in (
                    "actor",
                    "display_name",
                    "email",
                    "department",
                    "team",
                    "usual_pc",
                )
            ).casefold()
        ]
        return {
            "summary": summary,
            "users": sorted(matches, key=lambda u: u["display_name"] or u["actor"])[
                :limit
            ],
        }

    @app.get("/v1/directory/{actor}", tags=["Directory"])
    def profile(actor: str):
        for user in profiles():
            if user["actor"] == actor.upper():
                return user
        raise HTTPException(404, "Employee not found")
