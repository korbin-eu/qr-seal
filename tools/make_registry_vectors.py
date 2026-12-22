"""Generate test-vectors/registry-v1.json: signed brand-registry cases every implementation must agree on."""
import hashlib, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from qrseal.core import public_b64
from qrseal.registry import sign_registry, load_registry

seed = lambda s: hashlib.sha256(s.encode()).digest()
key = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-registry-vectors"))
other = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-registry-attacker"))
backup = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-registry-vectors-backup"))
NOW = 1798761600
keys = {"test-2027": "ml-dsa-87:" + public_b64(key), "test-2027-b": "ml-dsa-87:" + public_b64(backup)}
brands = {"voltway.example": {"name": "Voltway Mobility"}, "korbin.eu": {"name": "Korbin"}}
good = sign_registry(brands, key, "test-2027", 30, now=NOW)
tampered = dict(good, payload=good["payload"].replace("Voltway Mobility", "Voltway Mobility Bank"))
by_attacker = sign_registry(dict(brands, **{"evil.example": {"name": "Korbin"}}), other, "test-2027", 30, now=NOW)
unknown_key = dict(good, key="nobody-2027")
expired = sign_registry(brands, key, "test-2027", 30, now=NOW - 40 * 86400)
future = sign_registry(brands, key, "test-2027", 30, now=NOW + 86400)
by_backup = sign_registry(brands, backup, "test-2027-b", 30, now=NOW)
backup_as_main = dict(by_backup, key="test-2027")


def raw_sign(body, k=key, kid="test-2027"):
    """Sign any payload, even one sign_registry refuses to make."""
    payload = json.dumps(body, separators=(",", ":"))
    from qrseal.core import b64u
    return {"v": "QRB1", "key": kid, "payload": payload, "sig": b64u(k.sign(payload.encode(), b"QRB1"))}


year = raw_sign({"issued": NOW - 86400, "expires": NOW + 364 * 86400, "brands": brands})
max_ok = raw_sign({"issued": NOW - 86400, "expires": NOW - 86400 + 45 * 86400, "brands": brands})
str_dates = raw_sign({"issued": str(NOW - 86400), "expires": str(NOW + 86400), "brands": brands})
float_dates = raw_sign({"issued": NOW - 86400.5, "expires": NOW + 86400, "brands": brands})
exp_dates = dict(raw_sign({"issued": 0, "expires": 0, "brands": brands}))
_pl = json.dumps({"issued": float(NOW - 86400), "expires": NOW + 86400, "brands": brands}, separators=(",", ":")).replace(f"{float(NOW - 86400)}", "1.7986752e9")
from qrseal.core import b64u as _b
exp_dates = {"v": "QRB1", "key": "test-2027", "payload": _pl, "sig": _b(key.sign(_pl.encode(), b"QRB1"))}
with_log = sign_registry(brands, key, "test-2027", 30, now=NOW, log={"size": 2, "head": "ab" * 32})
cases = []
for name, doc in [("valid registry", good), ("payload changed after signing", tampered),
                  ("signed by another key under the pinned id", by_attacker), ("unknown key id", unknown_key),
                  ("expired registry", expired), ("registry issued in the future", future),
                  ("not a registry", {"brands": brands}),
                  ("signed by the pinned backup key", by_backup), ("backup key's signature under the main key id", backup_as_main),
                  ("valid for a year (longer than 45 days)", year), ("valid for exactly 45 days", max_ok),
                  ("dates as strings", str_dates), ("dates with fractions", float_dates), ("registry with log pointer", with_log),
                  ("issued written as 1.7986752e9", exp_dates)]:
    try:
        b = load_registry(doc, now=NOW, keys=keys); want = sorted(b)
    except ValueError:
        want = None
    cases.append({"name": name, "doc": doc, "brands": want})
    print(f"{'VALID' if want else 'REJECT':7s} {name}")
out = {"spec": "QR Seal brand registry QRB1", "now": NOW, "keys": keys, "cases": cases}
Path("test-vectors/registry-v1.json").write_text(json.dumps(out, ensure_ascii=False, indent=1))
