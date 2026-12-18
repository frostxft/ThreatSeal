"""Single-host branch authority and authenticated wire format."""

import base64
import hashlib
import json
import math
import os
import tempfile
import time
from collections import Counter
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as Signing
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as Kem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as DH
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field

BRANCHES = ("SCRANTON", "STAMFORD", "NASHUA", "CORPORATE")
KEM = "X25519+ML-KEM-768"
SIG = "ML-DSA-65"
SUITE = [KEM, SIG, "HKDF-SHA256", "AES-256-GCM"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Route(Strict):
    from_branch: str = Field(min_length=1, max_length=32)
    to_branch: str = Field(min_length=1, max_length=32)
    sender_actor: str = Field(min_length=1, max_length=64)


class Header(Route):
    msg_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    ts: int
    nonce: str = Field(max_length=16)
    kem_alg: str = Field(max_length=40)
    sig_alg: str = Field(max_length=32)


class Envelope(Header):
    x25519_epk: str = Field(max_length=44)
    kem_ct: str = Field(max_length=1452)
    ciphertext: str = Field(max_length=120000)
    signature: str = Field(max_length=4412)

    def aad(self):
        return canonical(self.model_dump(include=set(Header.model_fields)))


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def encode(raw):
    return base64.b64encode(raw).decode()


def decode(value, size=None):
    data = base64.b64decode(value, validate=True)
    if encode(data) != value or (size and len(data) != size):
        raise ValueError("Invalid wire encoding")
    return data


def fingerprint(key):
    return hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()


def certificate(branch, keys):
    return {
        "branch_id": branch,
        "display_name": branch.title(),
        "fingerprints": {k: fingerprint(v) for k, v in keys.items()},
    }


def initialize(path):
    root = Signing.generate()
    records = {}
    for branch in BRANCHES:
        keys = {
            "sign": Signing.generate(),
            "kem": Kem.generate(),
            "x25519": DH.generate(),
        }
        records[branch] = {
            "seeds": {k: encode(v.private_bytes_raw()) for k, v in keys.items()},
            "cert_signature": encode(root.sign(canonical(certificate(branch, keys)))),
        }
    # Publish a complete, owner-only file without overwriting a concurrent winner.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(
                canonical(
                    {"root": encode(root.private_bytes_raw()), "branches": records}
                )
            )
            f.flush()
            os.fsync(f.fileno())
            os.link(f.name, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(f.name)


class Authority:
    def __init__(self, path, allow_create):
        if allow_create and not path.exists():
            initialize(path)
        data = json.loads(path.read_bytes())
        self._signer = Signing.from_seed_bytes(decode(data["root"]))
        self.root = self._signer.public_key()
        self.keys = {}
        self.signatures = {}
        for branch in BRANCHES:
            record = data["branches"][branch]
            seeds = record["seeds"]
            self.keys[branch] = {
                "sign": Signing.from_seed_bytes(decode(seeds["sign"])),
                "kem": Kem.from_seed_bytes(decode(seeds["kem"])),
                "x25519": DH.from_private_bytes(decode(seeds["x25519"])),
            }
            self.signatures[branch] = decode(record["cert_signature"])

    def sign_digest(self, checksum):
        return self._signer.sign(bytes.fromhex(checksum))

    def describe(self, branch):
        cert = certificate(branch, self.keys[branch])
        try:
            self.root.verify(self.signatures[branch], canonical(cert))
            verified = True
        except InvalidSignature:
            verified = False
        return dict(**cert, cert_verified=verified)


def cipher(header, shared, domain):
    info = f"threatseal-pqc-v1|{header.from_branch}->{header.to_branch}".encode()
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=decode(header.nonce, 12),
        info=domain + info,
    ).derive(shared)
    return AESGCM(key)


def digest(aad, epk, ct, payload):
    return hashlib.sha256(aad + epk + ct + payload).digest()


def seal(authority, request, *, domain=b"", meta_out=None):
    receiver = authority.keys[request.to_branch]
    signing = (
        Signing.generate()
        if request.simulate_rogue
        else authority.keys[request.from_branch]["sign"]
    )
    nonce = os.urandom(12)
    header = Header(
        **request.model_dump(include=set(Route.model_fields)),
        msg_id=uuid4().hex,
        ts=int(time.time()),
        nonce=encode(nonce),
        kem_alg=KEM,
        sig_alg=SIG,
    )
    aad = canonical(header.model_dump())
    ephemeral = DH.generate()
    epk = ephemeral.public_key().public_bytes_raw()
    ss, ct = receiver["kem"].public_key().encapsulate()
    shared = ephemeral.exchange(receiver["x25519"].public_key()) + ss
    plaintext = canonical({"subject": request.subject, "body": request.body})
    payload = cipher(header, shared, domain).encrypt(nonce, plaintext, aad)
    signature = signing.sign(digest(aad, epk, ct, payload))
    if meta_out is not None:
        meta_out["actual_signer_fingerprint"] = fingerprint(signing)
        meta_out["payload_sha256_before"] = hashlib.sha256(payload).hexdigest()
    if request.simulate_tamper:
        orig_byte = payload[0]
        flipped_byte = orig_byte ^ 1
        payload = bytes([flipped_byte]) + payload[1:]
        if meta_out is not None:
            meta_out["tamper_diff"] = {
                "offset": 0,
                "original_hex": f"0x{orig_byte:02x}",
                "tampered_hex": f"0x{flipped_byte:02x}",
            }
            meta_out["payload_sha256_after"] = hashlib.sha256(payload).hexdigest()
    return Envelope(
        **header.model_dump(),
        x25519_epk=encode(epk),
        kem_ct=encode(ct),
        ciphertext=encode(payload),
        signature=encode(signature),
    )


def verify_signature(authority, env):
    if (env.kem_alg, env.sig_alg) != (KEM, SIG):
        raise ValueError("Unsupported suite")
    epk, ct, payload = (
        decode(env.x25519_epk, 32),
        decode(env.kem_ct, 1088),
        decode(env.ciphertext),
    )
    aad = env.aad()
    authority.keys[env.from_branch]["sign"].public_key().verify(
        decode(env.signature, 3309), digest(aad, epk, ct, payload)
    )
    return epk, ct, payload, aad


def unseal(authority, env, *, domain=b""):
    epk, ct, payload, aad = verify_signature(authority, env)
    receiver = authority.keys[env.to_branch]
    shared = receiver["x25519"].exchange(
        X25519PublicKey.from_public_bytes(epk)
    ) + receiver["kem"].decapsulate(ct)
    return json.loads(
        cipher(env, shared, domain).decrypt(decode(env.nonce, 12), payload, aad)
    )


def describe(env):
    raw = env.model_dump()
    wire = canonical(raw)
    payload = decode(env.ciphertext)
    probabilities = (n / len(payload) for n in Counter(payload).values())
    return dict(
        **env.model_dump(include=set(Header.model_fields)),
        raw_envelope=raw,
        ciphertext_preview=env.ciphertext[:64],
        signature_verified=True,
        envelope_sha256=hashlib.sha256(wire).hexdigest(),
        total_wire_bytes=len(wire),
        x25519_bytes=len(decode(env.x25519_epk)),
        mlkem_ct_bytes=len(decode(env.kem_ct)),
        mldsa_sig_bytes=len(decode(env.signature)),
        ciphertext_bytes=len(payload),
        entropy=round(-sum(p * math.log2(p) for p in probabilities), 3),
    )
