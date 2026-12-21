"""QR Seal v0.2 core: sealing and verifying URLs.

Wire format (appended to the URL fragment, so legacy scanners just open the URL):
    https://host/path?query#[original-fragment]~qs1.<selector>.<expiry>.<label>.<signature>
      selector  : [a-z0-9-]{1,32}, names the issuer key (like a DKIM selector)
      expiry    : unix seconds in base36, or "0" for none
      label     : base64url(UTF-8 text), human/spoken description, may be empty
      signature : base64url(Ed25519 signature, 64 bytes)

Signed message = "QRS1" NUL base_url NUL selector NUL expiry NUL label_utf8
base_url = the URL with the seal removed (and a dangling "#" removed).
The key is looked up for the URL's own host (or a parent domain), so a valid
seal always proves: "the owner of <domain> made this code, for this exact URL".
"""
from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MARK = "~qs1."
SEL_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# Algorithms a qs1 seal may use. Future formats (qs2: post-quantum batch seals) add their own.
QS1_ALGS = {"ed25519"}


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ub64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b36(n: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = digits[r] + out
    return out or "0"


def canonical(url: str) -> str:
    """Lower-case scheme and host; everything else is signed byte for byte."""
    p = urllib.parse.urlsplit(url)
    netloc = p.netloc
    if "@" in netloc:
        raise ValueError("URLs with userinfo (user@host) cannot be sealed")
    return urllib.parse.urlunsplit((p.scheme.lower(), netloc.lower(), p.path, p.query, p.fragment))


def _message(base_url: str, sel: str, exp: str, label: str) -> bytes:
    return b"\x00".join([b"QRS1", base_url.encode(), sel.encode(), exp.encode(), label.encode()])


def seal_url(url: str, key: Ed25519PrivateKey, selector: str, label: str = "",
             expires: int | None = None) -> str:
    """Return the sealed URL. `expires` is a unix timestamp."""
    if not SEL_RE.match(selector):
        raise ValueError("selector must match [a-z0-9-]{1,32}")
    if MARK in url:
        raise ValueError("URL is already sealed")
    base = canonical(url)
    if not base.startswith("https://"):
        raise ValueError("only https:// URLs can be sealed")
    exp = _b36(expires) if expires else "0"
    sig = key.sign(_message(base, selector, exp, label))
    sep = "" if "#" in base else "#"
    return f"{base}{sep}{MARK}{selector}.{exp}.{b64u(label.encode())}.{b64u(sig)}"


def split_seal(text: str):
    """Split scanned text into (base_url, seal_dict) or (text, None)."""
    i = text.rfind(MARK)
    if i < 0:
        return text, None
    base, raw = text[:i], text[i + len(MARK):]
    if base.endswith("#"):
        base = base[:-1]
    parts = raw.split(".")
    if len(parts) != 4:
        return base, {"malformed": True}
    sel, exp, lab, sig = parts
    try:
        return base, {"selector": sel, "exp": exp, "label": ub64u(lab).decode(),
                      "sig": ub64u(sig)}
    except Exception:
        return base, {"malformed": True}


# ---------------------------------------------------------------- key lookup
@dataclass
class KeyInfo:
    domain: str            # domain the key was published under
    public_key: bytes
    source: str            # "dns" | "well-known" | "local-trust"
    alg: str = "ed25519"   # algorithm named by the key record (k=)
    pq_required: bool = False  # domain demands post-quantum seals (pq=required)


@dataclass
class Resolver:
    """Finds issuer keys. Order: local trust store -> DNS TXT -> HTTPS .well-known.

    DNS record at  <selector>._qrseal.<domain>   TXT "v=QRS1; k=ed25519; p=<base64url key>"
    (empty p= means revoked, like DKIM).  Fallback: https://<domain>/.well-known/qrseal.json
    """
    local: dict = field(default_factory=dict)   # {domain: {selector: b64u-key}}
    use_network: bool = True
    timeout: float = 3.0

    def candidates(self, host: str):
        labels = host.split(".")
        # host itself and parents, but never a bare TLD
        return [".".join(labels[i:]) for i in range(len(labels) - 1)]

    def find(self, host: str, sel: str) -> KeyInfo | None:
        for dom in self.candidates(host):
            entry = self.local.get(dom, {})
            k = entry.get(sel)
            if k is not None:
                if not k:
                    return None
                alg, val = k.split(":", 1) if ":" in k else ("ed25519", k)
                return KeyInfo(dom, ub64u(val), "local-trust", alg.lower(),
                               entry.get("_pq") == "required")
        if not self.use_network:
            return None
        for dom in self.candidates(host):
            k = self._dns(dom, sel)
            if k is not None:
                return k or None
        return self._well_known(host, sel)

    def _dns(self, dom: str, sel: str):
        try:
            import dns.resolver
            ans = dns.resolver.resolve(f"{sel}._qrseal.{dom}", "TXT", lifetime=self.timeout)
        except Exception:
            return None
        for r in ans:
            txt = b"".join(r.strings).decode(errors="replace")
            f = {k.strip(): v.strip() for k, v in
                 (x.split("=", 1) for x in txt.split(";") if "=" in x)}
            if f.get("v") != "QRS1":
                continue
            if not f.get("p"):
                return b""  # revoked
            return KeyInfo(dom, ub64u(f["p"]), "dns", f.get("k", "ed25519").lower(),
                           f.get("pq", "").lower() == "required")
        return None

    def _well_known(self, host: str, sel: str):
        try:
            req = urllib.request.Request(f"https://{host}/.well-known/qrseal.json",
                                         headers={"User-Agent": "qrseal/0.1"})
            with urllib.request.urlopen(req, timeout=self.timeout,
                                        context=ssl.create_default_context()) as r:
                doc = json.loads(r.read(65536))
            k = doc.get("keys", {}).get(sel)
            if k and ":" in k and sel not in doc.get("revoked", []):
                alg, val = k.split(":", 1)
                return KeyInfo(host, ub64u(val), "well-known", alg.lower(),
                               doc.get("pq") == "required")
        except Exception:
            pass
        return None


# ---------------------------------------------------------------- verify
@dataclass
class Result:
    status: str           # VERIFIED | SIGNED | UNSEALED | INVALID | EXPIRED | NO_KEY | NOT_A_URL
    url: str              # where to go (seal stripped)
    host: str = ""
    signer: str = ""      # domain that holds the key
    brand: str = ""       # verified brand name, if any
    label: str = ""
    expires: int | None = None
    key_source: str = ""
    warnings: list = field(default_factory=list)

    @property
    def safe_to_open(self) -> bool:
        return self.status in ("VERIFIED", "SIGNED")

    def headline(self) -> str:
        return {
            "VERIFIED": f"Verified: {self.brand}",
            "SIGNED": f"Signed by {self.signer} (brand not verified)",
            "UNSEALED": "Unverified code - check the address yourself",
            "INVALID": "Warning: this code has been altered",
            "EXPIRED": "This code has expired",
            "NO_KEY": "Warning: issuer key not found or revoked",
            "NOT_A_URL": "Not a web address",
        }[self.status]

    def spoken(self) -> str:
        s = self.headline().replace(" - ", ". ").replace(":", ".")
        if self.label and self.status in ("VERIFIED", "SIGNED"):
            s += f". {self.label}"
        return s + "."

    def to_dict(self):
        d = {k: v for k, v in self.__dict__.items()}
        d.update(headline=self.headline(), spoken=self.spoken(), safe_to_open=self.safe_to_open)
        return d


def verify(text: str, resolver: Resolver | None = None, brands: dict | None = None,
           now: float | None = None) -> Result:
    resolver = resolver or Resolver()
    brands = brands or {}
    now = now or time.time()
    base, seal = split_seal(text.strip())
    try:
        p = urllib.parse.urlsplit(base)
        host = (p.hostname or "").lower()
    except ValueError:
        return Result("NOT_A_URL", base)
    if p.scheme not in ("http", "https") or not host:
        return Result("NOT_A_URL", base)
    warn = []
    if p.scheme == "http":
        warn.append("Connection is not encrypted (http)")
    if any(l.startswith("xn--") for l in host.split(".")):
        warn.append(f"Address uses look-alike characters: {host}")
    if p.username or "@" in p.netloc:
        warn.append("Address hides its real destination (user@host)")
    if seal is None:
        return Result("UNSEALED", base, host, warnings=warn)
    if seal.get("malformed"):
        return Result("INVALID", base, host, warnings=warn + ["Seal is malformed"])
    try:
        base_c = canonical(base)
    except ValueError:
        return Result("INVALID", base, host, warnings=warn)
    sel, exp, label = seal["selector"], seal["exp"], seal["label"]
    ki = resolver.find(host, sel) if SEL_RE.match(sel) else None
    if ki is None:
        return Result("NO_KEY", base, host, label="", warnings=warn)
    if ki.alg not in QS1_ALGS:
        # fail closed: never guess at an algorithm this format does not define
        return Result("NO_KEY", base, host, signer=ki.domain,
                      warnings=warn + [f"Key uses unsupported algorithm '{ki.alg}'"])
    if ki.pq_required:
        # downgrade protection: domain only accepts post-quantum seals
        return Result("INVALID", base, host, signer=ki.domain,
                      warnings=warn + [f"{ki.domain} requires post-quantum seals; this seal is classical"])
    try:
        Ed25519PublicKey.from_public_bytes(ki.public_key).verify(
            seal["sig"], _message(base_c, sel, exp, label))
    except (InvalidSignature, ValueError):
        return Result("INVALID", base, host, signer=ki.domain, warnings=warn)
    expires = int(exp, 36) if exp != "0" else None
    r = Result("SIGNED", base, host, signer=ki.domain, label=label, expires=expires,
               key_source=ki.source, warnings=warn)
    if expires and now > expires:
        r.status = "EXPIRED"
        return r
    b = brands.get(ki.domain)
    if b:
        r.status, r.brand = "VERIFIED", b["name"]
    return r


# ---------------------------------------------------------------- keys
def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_b64(key: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization as s
    return b64u(key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))


def dns_record(key: Ed25519PrivateKey) -> str:
    return f"v=QRS1; k=ed25519; p={public_b64(key)}"
