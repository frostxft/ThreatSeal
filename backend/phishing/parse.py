"""Extract evidence from supplied text. Authentication results are header claims."""

import re
from email import message_from_string, policy
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .lookalike import normalize

AUTH = ("spf", "dkim", "dmarc")
AuthPattern = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([\w-]+)", re.IGNORECASE)
UrlPattern = re.compile(r"https?://[^\s<>\x22\x27]+", re.IGNORECASE)
VisibleDomain = re.compile(
    r"^(?:https?://)?([\w.-]+\.[\w-]+)(?:[/:?#\s]|$)", re.IGNORECASE
)


class EmailInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_eml: str | None = Field(default=None, max_length=512_000)
    from_addr: str | None = Field(default=None, max_length=512)
    display_name: str | None = Field(default=None, max_length=512)
    to: list[str] = Field(default_factory=list, max_length=500)
    reply_to: str | None = Field(default=None, max_length=512)
    return_path: str | None = Field(default=None, max_length=512)
    subject: str = Field(default="", max_length=4096)
    body: str = Field(default="", max_length=512_000)
    auth_results: str | dict[str, str] | None = None
    attachments: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def input_mode(self):
        if self.raw_eml is None and not self.from_addr:
            raise ValueError("Supply raw_eml or from_addr")
        if self.raw_eml is not None and (
            not self.raw_eml.strip() or self.model_fields_set - {"raw_eml"}
        ):
            raise ValueError("Supply raw_eml alone")
        if (
            any(len(x) > 512 for x in self.to + self.attachments)
            or len(str(self.auth_results)) > 8192
        ):
            raise ValueError("Email field exceeds size limit")
        return self


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.text = []
        self.href = None
        self.anchor = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.handle_endtag("a")
            self.href = dict(attrs).get("href")
            self.anchor = []

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append((self.href, " ".join(self.anchor).strip()))
            self.href = None

    def close(self):
        super().close()
        self.handle_endtag("a")

    def handle_data(self, data):
        self.text.append(data)
        if self.href:
            self.anchor.append(data)


def mailbox(value):
    return next(
        ((name, addr) for name, addr in getaddresses([value or ""]) if addr), ("", "")
    )


def domain(address):
    return normalize(address.rpartition("@")[2]) if "@" in address else ""


def auth_claims(value):
    if isinstance(value, dict):
        pairs = [(k.lower(), v.lower()) for k, v in value.items()]
    else:
        pairs = [(k.lower(), v.lower()) for k, v in AuthPattern.findall(value or "")]
    priority = {"not_present": 0, "none": 1, "pass": 2, "softfail": 3, "fail": 4}
    result = dict.fromkeys(AUTH, "not_present")
    for key, status in pairs:
        if key in result and priority.get(status, 0) > priority[result[key]]:
            result[key] = status
    return result


DANGEROUS_SCHEMES = {"javascript", "data", "vbscript"}


def urls(text, anchors, *, overflow=None):
    result = []
    seen = set()
    for raw, visible in [
        *anchors,
        *((m.group(), "") for m in UrlPattern.finditer(text)),
    ]:
        raw = raw.rstrip(".,);")
        try:
            parsed = urlsplit(raw)
            host = normalize(parsed.hostname or "")
        except ValueError:
            continue
        if parsed.scheme in DANGEROUS_SCHEMES:
            # Preserve the scheme as evidence without returning executable payload text.
            raw = parsed.scheme + ":"
        elif parsed.scheme not in {"http", "https"} or not host:
            continue
        if (raw, visible) in seen:
            continue
        seen.add((raw, visible))
        if len(result) >= 100:
            if overflow is not None:
                overflow["urls_truncated"] = True
                if parsed.scheme in DANGEROUS_SCHEMES:
                    overflow["dangerous_scheme"] = parsed.scheme
            continue
        claim = VisibleDomain.match(visible)
        result.append(
            {
                "url": raw,
                "scheme": parsed.scheme,
                "host": host,
                "visible_text": visible or None,
                "visible_domain": normalize(claim[1]) if claim else None,
            }
        )
    return result


def unique(items, limit):
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
            if len(result) >= limit:
                break
    return result


def parse_email(payload):
    fields = payload.model_dump(exclude={"raw_eml"})
    parts = []
    anchors = []
    if payload.raw_eml is not None:
        msg = message_from_string(payload.raw_eml, policy=policy.default)
        from_headers = msg.get_all("From", [])
        all_from = unique(
            (
                (a.display_name, a.addr_spec)
                for h in from_headers
                for a in getattr(h, "addresses", ())
                if domain(a.addr_spec)
            ),
            100,
        )
        for header, key in (("Reply-To", "reply_to"), ("Return-Path", "return_path")):
            addresses = [
                addr
                for h in msg.get_all(header, [])
                for _, addr in getaddresses([str(h)])
                if addr
            ]
            fields[key] = addresses[0] if addresses else ""
            fields[key + "_domains"] = list(
                dict.fromkeys(domain(addr) for addr in addresses)
            )
        name, address = next(iter(all_from), ("", ""))
        fields["from_header_count"] = len(from_headers)
        fields.update(
            from_addr=address,
            display_name=name,
            subject=str(msg.get("Subject", "")),
            to=unique(
                (
                    addr
                    for _, addr in getaddresses(
                        [str(x) for k in ("To", "Cc") for x in msg.get_all(k, [])]
                    )
                    if addr
                ),
                500,
            ),
            auth_results="\n".join(
                str(x) for x in msg.get_all("Authentication-Results", [])
            ),
            attachments=[],
        )
        for part in msg.walk():
            name = part.get_filename()
            if (
                name
                and len(fields["attachments"]) < 100
                and name not in fields["attachments"]
            ):
                fields["attachments"].append(name)
            if name or part.get_content_disposition() == "attachment":
                continue
            if part.get_content_type() in {"text/plain", "text/html"}:
                try:
                    text = part.get_content()
                except (LookupError, ValueError):
                    continue
                parts.append((part.get_content_type(), text))
    else:
        parts.append(
            (
                "text/html"
                if re.search(r"<a[\s/>]", fields["body"], re.IGNORECASE)
                else "text/plain",
                fields["body"],
            )
        )
        all_from = [
            (fields["display_name"] or name, addr)
            for name, addr in getaddresses([fields["from_addr"]])
            if domain(addr)
        ]
        fields["display_name"], fields["from_addr"] = next(iter(all_from), ("", ""))
        fields["from_header_count"] = 1
    fields["all_from_addrs"] = all_from
    if not domain(fields["from_addr"]):
        raise ValueError("From address is required")
    text = []
    for kind, content in parts:
        if kind == "text/html":
            parser = Links()
            parser.feed(content)
            parser.close()
            text.append(" ".join(parser.text))
            anchors.extend(parser.links)
        else:
            text.append(content)
    fields["body"] = "\n".join(text)
    fields["auth"] = auth_claims(fields.pop("auth_results"))
    fields["urls"] = urls(fields["body"], anchors, overflow=fields)
    return fields
