"""Local key + trust store for the demo (~/.qrseal by default)."""
from __future__ import annotations
import json
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization as s
from .core import ID_RE, HOST_RE, alg_of, new_key, new_pq_key, public_b64

HOME = Path(os.environ.get("QRSEAL_HOME", Path.home() / ".qrseal"))


def _p(name):
    HOME.mkdir(parents=True, exist_ok=True)
    return HOME / name


def load_json(name, default):
    p = _p(name)
    return json.loads(p.read_text()) if p.exists() else default


def save_json(name, obj):
    _p(name).write_text(json.dumps(obj, indent=2, ensure_ascii=False))


def _key_path(domain: str, selector: str) -> Path:
    """Key file for a domain and selector. Both are validated so a name can never leave the key folder."""
    domain = domain.lower()
    if not HOST_RE.match(domain) or not ID_RE.match(selector):
        raise ValueError("invalid domain or selector")
    return _p("keys") / f"{domain}__{selector}.pem"


def keygen(domain: str, selector: str, pq: bool = False, alg: str = "ml-dsa-44"):
    path = _key_path(domain, selector)
    key = new_pq_key(alg) if pq else new_key()
    kd = _p("keys")
    kd.mkdir(exist_ok=True)
    pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    path.write_bytes(pem)
    os.chmod(path, 0o600)
    return key


def load_key(domain: str, selector: str):
    return s.load_pem_private_key(_key_path(domain, selector).read_bytes(), None)


def list_keys():
    kd = _p("keys")
    kd.mkdir(exist_ok=True)
    return sorted(tuple(f.stem.split("__")) for f in kd.glob("*.pem"))


def trust(domain: str, selector: str, pub: str):
    t = load_json("trust.json", {})
    t.setdefault(domain, {})[selector] = pub
    save_json("trust.json", t)


def revoke(domain: str, selector: str):
    trust(domain, selector, "")


def add_brand(domain: str, name: str):
    b = load_json("brands.json", {})
    b[domain] = {"name": name}
    save_json("brands.json", b)


def publish_local(domain, selector, key):
    trust(domain, selector, f"{alg_of(key)}:{public_b64(key)}")


def save_manifest(domain: str, manifest: dict):
    m = load_json("manifests.json", {})
    m.setdefault(domain, {})[manifest["batch"]] = manifest
    save_json("manifests.json", m)


def manifests():
    return {(d, b): m for d, bs in load_json("manifests.json", {}).items() for b, m in bs.items()}
