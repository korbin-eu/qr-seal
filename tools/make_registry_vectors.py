"""Generate test-vectors/registry-v1.json: signed brand-registry cases every implementation must agree on."""
import hashlib, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from qrseal.core import public_b64
from qrseal.registry import sign_registry, load_registry

seed = lambda s: hashlib.sha256(s.encode()).digest()
key = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-registry-vectors"))
other = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-registry-attacker"))
NOW = 1798761600
keys = {"test-2027": "ml-dsa-87:" + public_b64(key)}
brands = {"voltway.example": {"name": "Voltway Mobility"}, "korbin.eu": {"name": "Korbin"}}
good = sign_registry(brands, key, "test-2027", 30, now=NOW)
tampered = dict(good, payload=good["payload"].replace("Voltway Mobility", "Voltway Mobility Bank"))
by_attacker = sign_registry(dict(brands, **{"evil.example": {"name": "Korbin"}}), other, "test-2027", 30, now=NOW)
unknown_key = dict(good, key="nobody-2027")
expired = sign_registry(brands, key, "test-2027", 30, now=NOW - 40 * 86400)
future = sign_registry(brands, key, "test-2027", 30, now=NOW + 86400)
cases = []
for name, doc in [("valid registry", good), ("payload changed after signing", tampered),
                  ("signed by another key under the pinned id", by_attacker), ("unknown key id", unknown_key),
                  ("expired registry", expired), ("registry issued in the future", future),
                  ("not a registry", {"brands": brands})]:
    try:
        b = load_registry(doc, now=NOW, keys=keys); want = sorted(b)
    except ValueError:
        want = None
    cases.append({"name": name, "doc": doc, "brands": want})
    print(f"{'VALID' if want else 'REJECT':7s} {name}")
out = {"spec": "QR Seal brand registry QRB1", "now": NOW, "keys": keys, "cases": cases}
Path("test-vectors/registry-v1.json").write_text(json.dumps(out, ensure_ascii=False, indent=1))
