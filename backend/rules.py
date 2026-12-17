"""Evidence-backed contributions. A stage names a hypothesis, not a verdict."""

from math import log1p

from .features import NAMES
from .policy import POLICY

CORE = ["after_logon", "usb", "after_usb", "files", "external", "http", "foreign"]
WATCH = {
    "job",
    "competitor_mail",
    "competitor_attach",
    "competitor_web",
    "hacking",
    "leak",
    "cloud",
}
SIGNALS = {
    "after_logon": ("S1", "Unusual after-hours logon"),
    "usb": ("S3", "USB connection increase"),
    "after_usb": ("S3", "After-hours USB connection"),
    "files": ("S2", "Removable copy surge"),
    "external": ("S3", "External attachment increase"),
    "http": ("S1", "Unusual web volume"),
    "foreign": ("S1", "Logon on another account’s usual PC"),
    "supervisor": ("S1", "Supervisor workstation logon"),
    "job": ("S0", "Job-related browsing burst"),
    "competitor_mail": ("S0", "Mail to configured competitor"),
    "competitor_web": ("S0", "Competitor browsing burst"),
    "hacking": ("S1", "Monitoring tool keywords"),
    "exe": ("S1", "Executable on removable media"),
    "archive": ("S2", "Archive copies"),
    "new_type": ("S2", "New file extension"),
    "personal": ("S3", "External attachment with matching sender name"),
    "competitor_attach": ("S3", "Attachment to configured competitor"),
    "leak": ("S3", "Possible leak-site visit"),
    "cloud": ("S3", "Cloud-storage visit"),
    "recipients": ("S4", "Unusually broad recipient list"),
    "switch": ("S4", "Possible credential misuse"),
    "after_file": ("S3", "After-hours removable copies"),
    "first_usb": ("S3", "First observed USB connection"),
}


def reasons(vals, stats, refs, notes):
    out = []
    for i, k in enumerate(NAMES):
        x = vals[i]
        if not x or k not in SIGNALS:
            continue
        stage, title = SIGNALS[k]
        own, peer = stats["own"], stats["peer"]
        z = own[2][i] if own else 0
        p = peer[2][i] if peer else 0
        novel = i in stats["novel"]
        u = z if own else p
        if not own and not peer:
            continue
        strength = max(0, u - 2) + (0.35 * max(0, p - 2) if own and u > 1 else 0)
        if novel:
            strength += 2
        if k in ("after_usb", "after_logon", "after_file", "foreign") and novel:
            strength += 4
        if k == "first_usb":
            strength = 6 if own else 0
        if (
            k
            in (
                "usb",
                "files",
                "external",
                "http",
                "archive",
                "recipients",
                "job",
                "competitor_web",
                "competitor_mail",
                "new_type",
            )
            and u < 3
        ):
            continue
        if k in ("http", "external", "recipients", "new_type"):
            strength *= 0.35
        if k in ("usb", "files") and u >= 4:
            strength += log1p(x)
        # Common in background traffic. Require a change or a second channel.
        if (
            k in ("personal", "competitor_attach", "cloud", "exe")
            and not novel
            and u < 4
        ):
            continue
        if k in ("job", "competitor_web") and (x < 8 or u < 5):
            continue
        if k == "competitor_mail" and u < 5:
            continue
        if (
            k in ("after_logon", "after_usb")
            and vals[NAMES.index("after_usb")]
            and u >= 1
        ):
            strength += 3
        if k == "supervisor":
            strength += 7
        if k == "switch":
            strength += 9
        if k == "exe":
            strength += 8
        if k == "personal":
            strength += 6
        if k == "competitor_attach":
            strength += 2
        if k == "hacking" and x >= 2:
            strength += 8
        if k == "leak":
            strength += 12
        if k == "cloud":
            strength += 2
        if strength <= 0:
            continue
        explanation = f"{x} observed"
        if own:
            explanation += f", own median {own[0][i]:g} ({z:g}σ)"
        if peer:
            explanation += f", role median {peer[0][i]:g} ({p:g}σ)"
        if novel:
            explanation += "; absent from prior active days in window"
        if k in ("leak", "cloud"):
            explanation += ". A visit does not establish an upload."
        if k == "switch":
            explanation += ". " + " ".join(notes)
        if k == "personal":
            explanation += ". A local-part match does not verify ownership."
        out.append(
            {
                "key": k,
                "stage": stage,
                "title": title,
                "explanation": explanation,
                "contribution": round(
                    POLICY.weights[stage] * min(25, strength + 0.1 * log1p(x)), 4
                ),
                "refs": refs[k],
            }
        )
    return sorted(out, key=lambda r: -r["contribution"])
