"""QR Seal v1.0 core: sealing and verifying URLs.

A sealed URL is an ordinary https URL whose fragment ends in one or more seals:

    https://host/path?query#[original-fragment]~qs2.<...>~qs1.<...>

Legacy scanners open the URL as usual; fragments are never sent to servers.

qs1 (classical, offline):
    ~qs1.<selector>.<expiry>.<label>.<signature>
    signature = Ed25519 over "QRS1" NUL base NUL selector NUL expiry NUL label

qs2 (post-quantum batch seal, online):
    ~qs2.<selector>.<batch>.<index>.<expiry>.<label>.<salt>
    The issuer hashes every code of a batch into a Merkle tree (RFC 9162 tree
    hash, SHA-256) and signs the root once with ML-DSA-44 (FIPS 204). The
    scanner downloads the signed batch manifest from the key domain, recomputes
    the leaf and the root, and checks the root signature. A qs2 seal is shorter
    than a qs1 seal and its security rests on SHA-256 and ML-DSA.

base   = the scanned text before the first seal marker, without a dangling "#",
         with scheme and host lower-cased.
Keys   = DNS TXT "<selector>._qrseal.<domain>" = "v=QRS1; k=<alg>; p=<base64url key>[; pq=required]"
         or https://<domain>/.well-known/qrseal.json. The key must sit on the URL's
         own host or a parent domain, so a seal cannot be moved to another site.
See SPEC.md for the normative text.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import struct
import time
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA87PrivateKey, MLDSA87PublicKey)

MARK = "~qs1."           # kept for backwards compatibility
SEAL_RE = re.compile(r"~qs([0-9])\.")
ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
SEL_RE = ID_RE
ALGS = {"qs1": {"ed25519"}, "qs2": {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}}
# ML-DSA parameter sets (FIPS 204): private class, public class. The signature only lives in the batch
# file, so a stronger level makes printed codes no bigger; only the DNS key record grows.
MLDSA = {"ml-dsa-44": (MLDSA44PrivateKey, MLDSA44PublicKey),
         "ml-dsa-65": (MLDSA65PrivateKey, MLDSA65PublicKey),
         "ml-dsa-87": (MLDSA87PrivateKey, MLDSA87PublicKey)}
PQ_PRIVATE = tuple(v[0] for v in MLDSA.values())
QS1_ALGS = ALGS["qs1"]
MAX_BATCH = 65536
MLDSA_CTX = b"QRS2"


# ---------------------------------------------------------------- encoding
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ub64u(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b36(n: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = digits[r] + out
    return out or "0"


def _ub36(s: str, max_len: int = 8) -> int:
    """Base36 number in its one canonical form: no leading zeros, at most max_len digits."""
    if not re.fullmatch(r"0|[1-9a-z][0-9a-z]{0,%d}" % (max_len - 1), s):
        raise ValueError("not canonical base36")
    return int(s, 36)


def canonical(url: str) -> str:
    """Lower-case scheme and host; everything else is signed byte for byte."""
    p = urllib.parse.urlsplit(url)
    if "@" in p.netloc:
        raise ValueError("URLs with userinfo (user@host) cannot be sealed")
    return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path, p.query, p.fragment))


MAX_LABEL = 64
# A plain DNS name: LDH labels, at least two, and the last one (the TLD) contains a letter, so an IP
# address such as 169.254.169.254 is never a host a verifier would fetch from.
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.(?=[a-z0-9-]*[a-z])[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
NETLOC_RE = re.compile(r"^([^:]+)(:[0-9]{1,5})?$")


def _label(label: str) -> str:
    """Labels are short plain text: no control, format (bidi) or line-separator characters."""
    if len(label) > MAX_LABEL or any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in label):
        raise ValueError("label not allowed")
    return label


def plain_host(netloc: str) -> str | None:
    """The host if netloc is a plain ASCII domain name with an optional port, else None."""
    m = NETLOC_RE.match(netloc.lower())
    if not m or not HOST_RE.match(m.group(1)) or len(m.group(1)) > 253:
        return None
    return m.group(1)


def parse(text: str):
    """Split scanned text into (base_url, [seal dicts]). Malformed seals get {"malformed": True}."""
    h = text.find("#")
    m = SEAL_RE.search(text, h) if h >= 0 else None
    if not m:
        return text, []
    base, rest = text[:m.start()], text[m.start():]
    if base.endswith("#") and base.index("#") == len(base) - 1:
        base = base[:-1]  # the "#" that only introduces the seals
    seals = []
    for part in re.split(r"(?=~qs[0-9]\.)", rest):
        if not part:
            continue
        v, fields = part[3], part[5:].split(".")
        try:
            if v == "1" and len(fields) == 4:
                sel, exp, lab, sig = fields
                _ub36(exp)
                seals.append({"v": "qs1", "selector": sel, "exp": exp,
                              "label": _label(ub64u(lab).decode()), "sig": ub64u(sig)})
            elif v == "2" and len(fields) == 6:
                sel, batch, idx, exp, lab, salt = fields
                _ub36(exp)
                seals.append({"v": "qs2", "selector": sel, "batch": batch, "index": _ub36(idx, 4),
                              "exp": exp, "label": _label(ub64u(lab).decode()), "salt": ub64u(salt)})
            elif v in "12":
                seals.append({"v": "qs" + v, "malformed": True})
            else:
                seals.append({"v": "qs" + v, "unknown": True})
        except (ValueError, UnicodeDecodeError):
            seals.append({"v": "qs" + v, "malformed": True})
    return base, seals


def split_seal(text: str):
    """v0.x helper: (base, first qs1 seal or None)."""
    base, seals = parse(text)
    for s in seals:
        if s.get("v") == "qs1":
            return base, s
    return base, (seals[0] if seals else None)


def _append(url: str, seal: str) -> str:
    return url + seal if "#" in url else url + "#" + seal


def _check_base(url: str) -> str:
    base, existing = parse(url)
    base = canonical(base)
    if not base.startswith("https://"):
        raise ValueError("only https:// URLs can be sealed")
    if plain_host(urllib.parse.urlsplit(base).netloc) is None:
        raise ValueError("the host must be a plain ASCII domain name (use the xn-- form for IDNs)")
    return base


# ---------------------------------------------------------------- qs1
def _msg1(base: str, sel: str, exp: str, label: str) -> bytes:
    return b"\x00".join([b"QRS1", base.encode(), sel.encode(), exp.encode(), label.encode()])


def seal_url(url: str, key: Ed25519PrivateKey, selector: str, label: str = "",
             expires: int | None = None) -> str:
    """Add a qs1 seal. `url` may already carry other seals (e.g. a qs2 seal)."""
    if not ID_RE.match(selector):
        raise ValueError("selector must match [a-z0-9-]{1,32}")
    if any(s.get("v") == "qs1" for s in parse(url)[1]):
        raise ValueError("URL already has a qs1 seal")
    base = _check_base(url)
    _label(label)
    exp = _b36(expires) if expires else "0"
    sig = key.sign(_msg1(base, selector, exp, label))
    text = url if parse(url)[1] else base
    return _append(text, f"~qs1.{selector}.{exp}.{b64u(label.encode())}.{b64u(sig)}")


# ---------------------------------------------------------------- qs2 (Merkle batch, ML-DSA-44)
def _leaf_data(batch: str, index: int, salt: bytes, base: str, label: str, exp: str) -> bytes:
    return b"\x00".join([b"QRS2-LEAF", batch.encode(), struct.pack(">I", index), salt,
                         base.encode(), label.encode(), exp.encode()])


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def tree_root(leaves: list[bytes]) -> bytes:
    """RFC 9162 Merkle tree hash over pre-hashed leaves."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + tree_root(leaves[:k]) + tree_root(leaves[k:])).digest()


def _msg_root(batch: str, sel: str, size: int, root: bytes, exp: str) -> bytes:
    return b"\x00".join([b"QRS2-ROOT", batch.encode(), sel.encode(), struct.pack(">I", size), root, exp.encode()])


class Batch:
    """Collect codes, then sign them all at once with ML-DSA-44.

        b = Batch("2026-launch")
        i = b.add("https://example.com/p/1", label="Product 1")
        manifest, urls = b.sign(mldsa_key, "pq1")
        # publish manifest at https://example.com/.well-known/qrseal/batch/2026-launch.json
    """

    def __init__(self, batch_id: str, expires: int | None = None):
        if not ID_RE.match(batch_id):
            raise ValueError("batch id must match [a-z0-9-]{1,32}")
        self.id, self.exp = batch_id, (_b36(expires) if expires else "0")
        self.items: list[tuple[str, str, str, bytes]] = []  # (url, base, label, salt)

    def add(self, url: str, label: str = "", salt: bytes | None = None) -> int:
        if len(self.items) >= MAX_BATCH:
            raise ValueError(f"a batch holds at most {MAX_BATCH} codes")
        import os
        _label(label)
        self.items.append((url, _check_base(url), label, salt if salt is not None else os.urandom(16)))
        return len(self.items) - 1

    def sign(self, key, selector: str):
        if not ID_RE.match(selector):
            raise ValueError("selector must match [a-z0-9-]{1,32}")
        leaves = [leaf_hash(_leaf_data(self.id, i, salt, base, label, self.exp))
                  for i, (_, base, label, salt) in enumerate(self.items)]
        root = tree_root(leaves)
        sig = key.sign(_msg_root(self.id, selector, len(leaves), root, self.exp), MLDSA_CTX)
        manifest = {"v": "QRS2", "batch": self.id, "selector": selector, "alg": alg_of(key),
                    "size": len(leaves), "exp": self.exp, "root": b64u(root), "sig": b64u(sig),
                    "leaves": [b64u(x) for x in leaves]}
        urls = [_append(url if parse(url)[1] else base,
                        f"~qs2.{selector}.{self.id}.{_b36(i)}.{self.exp}.{b64u(label.encode())}.{b64u(salt)}")
                for i, (url, base, label, salt) in enumerate(self.items)]
        return manifest, urls


def new_batch_id(prefix: str = "c") -> str:
    """A fresh batch id for a single code: prefix and 80 random bits (20 hex digits).

    Random only: ids never collide in practice (a collision would overwrite another code's
    published manifest) and they don't reveal when a code was made.
    """
    import os
    return f"{prefix}-{os.urandom(10).hex()}"


def seal_one(url: str, key, selector: str, label: str = "", expires: int | None = None,
             batch_id: str | None = None):
    """Seal one URL with the format that belongs to the key.

    ML-DSA-44 (the default since 1.1): a qs2 seal in a batch of one. Returns (url, manifest); the
    issuer publishes the manifest at /.well-known/qrseal/batch/<batch>.json.
    Ed25519 (legacy): a qs1 seal. Returns (url, None).
    """
    if isinstance(key, PQ_PRIVATE):
        b = Batch(batch_id or new_batch_id(), expires=expires)
        b.add(url, label)
        manifest, urls = b.sign(key, selector)
        return urls[0], manifest
    return seal_url(url, key, selector, label, expires), None


# ---------------------------------------------------------------- key + manifest lookup
@dataclass
class KeyInfo:
    domain: str
    public_key: bytes
    source: str                # "dns" | "well-known" | "local-trust"
    alg: str = "ed25519"
    pq_required: bool = False


def _txt_fields(txt: str) -> dict:
    return {k.strip().lower(): v.strip() for k, v in (x.split("=", 1) for x in txt.split(";") if "=" in x)}


# Shown on every code that passes on a classical (Ed25519) seal alone. In December 2026 the NSA
# put 256-bit elliptic curves, Ed25519 included, on its replace-now list.
CLASSICAL_WARNING = "Classical seal (Ed25519): ask the issuer to move to a post-quantum seal"

LOOKUP_FAILED = object()  # a key lookup failed (timeout, SERVFAIL): the result is UNAVAILABLE


@dataclass
class Resolver:
    """Finds issuer keys and batch manifests.

    Order: local trust store -> DNS TXT -> HTTPS .well-known.
    local = {domain: {selector: "alg:base64url-key" | "" (revoked), "_pq": "required"}}
    manifests = {(domain, batch): manifest dict}  (local store, for tests and offline demos)
    """
    local: dict = field(default_factory=dict)
    manifests: dict = field(default_factory=dict)
    use_network: bool = True
    timeout: float = 3.0
    # Keys are looked up over DNS-over-HTTPS (TLS-authenticated, so a hostile Wi-Fi network can't
    # answer with its own key). "" uses the system resolver instead (plain DNS: only on trusted
    # networks, or with a DNSSEC-validating resolver). There is no fallback from one to the other.
    doh: str = "https://cloudflare-dns.com/dns-query"
    cache_ttl: float = 3600.0  # seconds to reuse a key or batch file; fewer fetches = less scan tracking
    _cache: dict = field(default_factory=dict, repr=False)

    def _cached(self, key, fn):
        hit = self._cache.get(key)
        now = time.monotonic()
        if hit and now - hit[0] < self.cache_ttl:
            return hit[1]
        val = fn()
        if val is not LOOKUP_FAILED and val is not None:  # never cache failures or misses
            if len(self._cache) > 512:
                self._cache.clear()
            self._cache[key] = (now, val)
        return val

    def candidates(self, host: str):
        labels = host.split(".")
        return [".".join(labels[i:]) for i in range(len(labels) - 1)]

    def find(self, host: str, sel: str):
        """KeyInfo, None (no key or revoked), or LOOKUP_FAILED (DNS error: stop, don't fall back)."""
        for dom in self.candidates(host):
            entry = self.local.get(dom, {})
            k = entry.get(sel)
            if k is not None:
                if not k:
                    return None
                alg, val = k.split(":", 1) if ":" in k else ("ed25519", k)
                return KeyInfo(dom, ub64u(val), "local-trust", alg.lower(), entry.get("_pq") == "required")
        if not self.use_network:
            return None
        for dom in self.candidates(host):
            k = self._dns(dom, sel)
            if k is LOOKUP_FAILED:
                return k
            if k is not None:
                return k or None
        return self._well_known(host, sel)

    def _txt(self, name: str):
        """TXT strings for a name: a list (empty if the name has none), or LOOKUP_FAILED.

        Uses DNS-over-HTTPS when `doh` is set, else the system resolver. Never falls back from one
        transport to the other: an attacker who can block DoH must not be able to force a lookup
        over plain DNS they can spoof. It never moves on to another name: that is the caller's job.
        """
        if not self.doh:
            try:
                import dns.resolver
                ans = dns.resolver.resolve(name, "TXT", lifetime=self.timeout)
                return [b"".join(r.strings).decode(errors="replace") for r in ans]
            except Exception as e:
                if {c.__name__ for c in type(e).__mro__} & {"NXDOMAIN", "NoAnswer"}:
                    return []
                return LOOKUP_FAILED
        try:
            req = urllib.request.Request(f"{self.doh}?name={urllib.parse.quote(name)}&type=TXT",
                                         headers={"Accept": "application/dns-json", "User-Agent": "qrseal"})
            with urllib.request.urlopen(req, timeout=self.timeout, context=ssl.create_default_context()) as r:
                j = json.loads(r.read(1_000_000))
        except Exception:
            return LOOKUP_FAILED
        if j.get("Status") == 3:
            return []
        if j.get("Status") != 0:
            return LOOKUP_FAILED
        out = []
        for a in j.get("Answer") or []:
            if a.get("type") == 16:
                parts = re.findall(r'"((?:[^"\\]|\\.)*)"', a.get("data", "")) or [a.get("data", "")]
                out.append("".join(parts))
        return out

    def _dns(self, dom: str, sel: str):
        """KeyInfo; b"" for revoked or ambiguous; None for no record; LOOKUP_FAILED on a DNS error."""
        txts = self._cached(("txt", sel, dom), lambda: self._txt(f"{sel}._qrseal.{dom}"))
        if txts is LOOKUP_FAILED:
            return LOOKUP_FAILED
        recs = [f for f in (_txt_fields(t) for t in txts) if f.get("v") == "QRS1"]
        if not recs:
            return None
        if len(recs) > 1 or not recs[0].get("p"):
            return b""  # revoked, or several records: fail closed
        f = recs[0]
        try:
            return KeyInfo(dom, ub64u(f["p"]), "dns", f.get("k", "ed25519").lower(),
                           f.get("pq", "").lower() == "required")
        except ValueError:
            return b""

    def _fetch_json(self, url: str):
        req = urllib.request.Request(url, headers={"User-Agent": "qrseal/1.0"})
        with urllib.request.urlopen(req, timeout=self.timeout, context=ssl.create_default_context()) as r:
            return json.loads(r.read(4_000_000))

    def _well_known(self, host: str, sel: str):
        try:
            doc = self._fetch_json(f"https://{host}/.well-known/qrseal.json")
            k = doc.get("keys", {}).get(sel)
            if k and ":" in k and sel not in doc.get("revoked", []):
                alg, val = k.split(":", 1)
                return KeyInfo(host, ub64u(val), "well-known", alg.lower(), doc.get("pq") == "required")
        except Exception:
            pass
        return None

    def manifest(self, domain: str, batch: str):
        if (domain, batch) in self.manifests:
            return self.manifests[(domain, batch)]
        if not self.use_network:
            return None
        def fetch():
            try:
                return self._fetch_json(f"https://{domain}/.well-known/qrseal/batch/{batch}.json")
            except Exception:
                return None
        return self._cached(("batch", domain, batch), fetch)


# ---------------------------------------------------------------- verification
@dataclass
class Result:
    status: str           # VERIFIED | SIGNED | UNSEALED | INVALID | EXPIRED | NO_KEY | UNAVAILABLE | NOT_A_URL
    url: str
    host: str = ""
    signer: str = ""
    brand: str = ""
    label: str = ""
    expires: int | None = None
    key_source: str = ""
    seal: str = ""        # "qs1" | "qs2"
    post_quantum: bool = False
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
            "UNAVAILABLE": "Could not check this code right now",
            "NOT_A_URL": "Not a web address",
        }[self.status]

    def spoken(self) -> str:
        """A calm, plain sentence for screen readers and read-aloud scanners."""
        label = f" {self.label}." if self.label else ""
        return {
            "VERIFIED": f"Verified. This code is from {self.brand}.{label}",
            "SIGNED": f"Signed by {self.signer}. The brand behind it is not verified.{label}",
            "UNSEALED": "This code has no seal. Check the web address before you open it.",
            "INVALID": "Be careful. This code was changed after it was made. Do not open it.",
            "EXPIRED": "This code has expired.",
            "NO_KEY": "Be careful. The maker of this code could not be confirmed.",
            "UNAVAILABLE": "This code could not be checked right now.",
            "NOT_A_URL": "This is not a web address.",
        }[self.status]

    def to_dict(self):
        d = dict(self.__dict__)
        d.update(headline=self.headline(), spoken=self.spoken(), safe_to_open=self.safe_to_open)
        return d


# Ed25519 public keys that must never be trusted: the 8 small-order points, plus the
# non-canonical sign-bit forms of x = 0 points. A small-order key accepts forged signatures.
_WEAK_ED25519 = {bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")}


def weak_ed25519_key(pub: bytes) -> bool:
    """True for keys that are the wrong length, non-canonical (y >= p) or of small order."""
    if len(pub) != 32:
        return True
    y = int.from_bytes(pub, "little") & ((1 << 255) - 1)
    return y >= 2 ** 255 - 19 or pub in _WEAK_ED25519


def _verify_qs1(seal, base_c, host, ki: KeyInfo, now) -> tuple[str, dict]:
    if ki.alg not in ALGS["qs1"]:
        return "NO_KEY", {"warn": f"Key uses unsupported algorithm '{ki.alg}'"}
    if weak_ed25519_key(ki.public_key):
        return "NO_KEY", {"warn": "The published key is not a valid Ed25519 public key"}
    try:
        Ed25519PublicKey.from_public_bytes(ki.public_key).verify(
            seal["sig"], _msg1(base_c, seal["selector"], seal["exp"], seal["label"]))
    except (InvalidSignature, ValueError):
        return "INVALID", {}
    return "OK", {}


def _verify_qs2(seal, base_c, ki: KeyInfo, resolver: Resolver) -> tuple[str, dict]:
    if ki.alg not in ALGS["qs2"]:
        return "NO_KEY", {"warn": f"Key uses unsupported algorithm '{ki.alg}'"}
    if not ID_RE.match(seal["batch"]):
        return "INVALID", {}
    m = resolver.manifest(ki.domain, seal["batch"])
    if not m:
        return "UNAVAILABLE", {"warn": "Batch manifest could not be fetched"}
    try:
        leaves = [ub64u(x) for x in m["leaves"]]
        root, sig = ub64u(m["root"]), ub64u(m["sig"])
        ok_shape = (m.get("v") == "QRS2" and m.get("batch") == seal["batch"] and m.get("selector") == seal["selector"]
                    and m.get("alg") == ki.alg and type(m.get("size")) is int and m.get("size") == len(leaves) <= MAX_BATCH
                    and m.get("exp") == seal["exp"] and all(len(x) == 32 for x in leaves))
    except (KeyError, ValueError, TypeError):
        return "INVALID", {"warn": "Batch manifest is malformed"}
    if not ok_shape or seal["index"] >= len(leaves):
        return "INVALID", {}
    leaf = leaf_hash(_leaf_data(seal["batch"], seal["index"], seal["salt"], base_c, seal["label"], seal["exp"]))
    if leaf != leaves[seal["index"]] or tree_root(leaves) != root:
        return "INVALID", {}
    try:
        MLDSA[ki.alg][1].from_public_bytes(ki.public_key).verify(
            sig, _msg_root(seal["batch"], seal["selector"], len(leaves), root, seal["exp"]), MLDSA_CTX)
    except (InvalidSignature, ValueError):
        return "INVALID", {}
    return "OK", {}


def verify(text: str, resolver: Resolver | None = None, brands: dict | None = None,
           now: float | None = None) -> Result:
    resolver = resolver or Resolver()
    brands = brands or {}
    now = now or time.time()
    base, seals = parse(text.strip(" \t\n\r\f"))  # ASCII whitespace only, same in every implementation
    if re.search(r"[\x00-\x20\x7f]", base):
        return Result("NOT_A_URL", base)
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
    if not host.isascii() or any(lab.startswith("xn--") for lab in host.split(".")):
        warn.append(f"Address uses look-alike characters: {host}")
    if "\\" in p.netloc or "%" in p.netloc:
        warn.append("Address is written in an unusual way")
    if p.username or "@" in p.netloc:
        warn.append("Address hides its real destination (user@host)")
    if not seals:
        return Result("UNSEALED", base, host, warnings=warn)
    known = [s for s in seals if not s.get("unknown")]
    if not known:
        return Result("INVALID", base, host, warnings=warn + ["Seal format not supported"])
    seals = known
    if any(s.get("malformed") for s in seals) or len({s["v"] for s in seals}) != len(seals):
        return Result("INVALID", base, host, warnings=warn + ["Seal is malformed"])
    try:
        base_c = canonical(base)
    except ValueError:
        return Result("INVALID", base, host, warnings=warn)
    if plain_host(p.netloc) is None:
        return Result("INVALID", base, host, warnings=warn + ["Sealed codes must use a plain domain name"])

    # strongest seal first: qs2 (post-quantum), then qs1
    order = sorted(seals, key=lambda s: s["v"], reverse=True)
    last = None
    for seal in order:
        if not SEL_RE.match(seal["selector"]):
            return Result("INVALID", base, host, warnings=warn + ["Seal is malformed"])
        ki = resolver.find(host, seal["selector"])
        if ki is LOOKUP_FAILED:
            last = Result("UNAVAILABLE", base, host, warnings=warn + ["The issuer's key could not be looked up"])
            continue
        if ki is None:
            last = Result("NO_KEY", base, host, warnings=list(warn))
            continue
        if seal["v"] == "qs1" and ki.pq_required:
            return Result("INVALID", base, host, signer=ki.domain, seal="qs1", warnings=warn + [
                f"{ki.domain} requires post-quantum seals; this seal is classical"])
        if seal["v"] == "qs1":
            st, info = _verify_qs1(seal, base_c, host, ki, now)
        else:
            st, info = _verify_qs2(seal, base_c, ki, resolver)
        w = warn + ([info["warn"]] if info.get("warn") else [])
        if st == "INVALID":
            # any seal that is present but wrong means the code was tampered with
            return Result("INVALID", base, host, signer=ki.domain, seal=seal["v"], warnings=w)
        if st in ("NO_KEY", "UNAVAILABLE"):
            last = Result(st, base, host, signer=ki.domain, seal=seal["v"], warnings=w)
            continue
        if seal["v"] == "qs1":
            w = w + [CLASSICAL_WARNING]
        expires = _ub36(seal["exp"]) if seal["exp"] != "0" else None
        r = Result("SIGNED", base, host, signer=ki.domain, label=seal["label"], expires=expires,
                   key_source=ki.source, seal=seal["v"], post_quantum=seal["v"] == "qs2", warnings=w)
        if expires and now > expires:
            r.status = "EXPIRED"
            return r
        b = brands.get(ki.domain)
        if b:
            r.status, r.brand = "VERIFIED", b["name"]
        return r
    return last


# ---------------------------------------------------------------- keys
def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def new_pq_key(alg: str = "ml-dsa-44"):
    """A post-quantum key: ml-dsa-44 (default), ml-dsa-65 or ml-dsa-87 (the CNSA 2.0 level)."""
    return MLDSA[alg][0].generate()


def public_raw(key) -> bytes:
    from cryptography.hazmat.primitives import serialization as s
    return key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)


def public_b64(key) -> str:
    return b64u(public_raw(key))


def alg_of(key) -> str:
    for name, (priv, pub) in MLDSA.items():
        if isinstance(key, (priv, pub)):
            return name
    return "ed25519"


def dns_record(key, pq_required: bool = False) -> str:
    rec = f"v=QRS1; k={alg_of(key)}; p={public_b64(key)}"
    return rec + ("; pq=required" if pq_required else "")
