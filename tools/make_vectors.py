"""Generate test-vectors/qrseal-v1.json: shared conformance cases for every QR Seal implementation.
Keys come from fixed seeds so the file is reproducible except for ML-DSA signatures (randomised by design)."""
import json, hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey
from qrseal.core import Batch, Resolver, seal_url, seal_one, verify, public_b64, b64u, _msg1

seed = lambda s: hashlib.sha256(s.encode()).digest()
ed = Ed25519PrivateKey.from_private_bytes(seed("qrseal-vectors-ed25519"))
other = Ed25519PrivateKey.from_private_bytes(seed("qrseal-vectors-other"))
pq = MLDSA44PrivateKey.from_seed_bytes(seed("qrseal-vectors-mldsa44"))
pq65 = MLDSA65PrivateKey.from_seed_bytes(seed("qrseal-vectors-mldsa65"))
pq87 = MLDSA87PrivateKey.from_seed_bytes(seed("qrseal-vectors-mldsa87"))
NOW = 1798761600  # 2027-01-01T00:00:00Z
trust = {"voltway.example": {"qr1": "ed25519:" + public_b64(ed), "pq1": "ml-dsa-44:" + public_b64(pq),
                             "old": "", "pqonly": "ml-dsa-44:" + public_b64(ed),
                             "pq65": "ml-dsa-65:" + public_b64(pq65), "pq87": "ml-dsa-87:" + public_b64(pq87),
                             "pq87as44": "ml-dsa-44:" + public_b64(pq87)},
         "voltway-support.example": {"qr1": "ed25519:" + public_b64(other)},
         "strict.example": {"qr1": "ed25519:" + public_b64(ed), "_pq": "required"}}
brands = {"voltway.example": {"name": "Voltway Mobility"}}

b = Batch("vec-2027", expires=NOW + 86400 * 365)
salts = [seed(f"salt{i}")[:16] for i in range(3)]
for i in range(3):
    b.add(f"https://voltway.example/p/s2?sn=VEC{i}", label=f"Voltway S2 #{i}", salt=salts[i])
manifest, pq_urls = b.sign(pq, "pq1")
attacker = MLDSA44PrivateKey.from_seed_bytes(seed("qrseal-vectors-attacker"))
bf = Batch("vec-forged", expires=NOW + 86400 * 365)
for i in range(3):
    bf.add(f"https://voltway.example/p/s2?sn=VEC{i}", label=f"Voltway S2 #{i}", salt=salts[i])
forged, _ = bf.sign(attacker, "pq1")
boolsize = dict(manifest, batch="vec-boolsize", size=True)
# 1.1 default: one code, one qs2 seal, batch of one
one_a, man_a = seal_one("https://voltway.example/pay/one", pq, "pq1", "Single code A", NOW + 86400, batch_id="c-vec-one-a")
one_b, man_b = seal_one("https://voltway.example/pay/two", pq, "pq1", "Single code B", NOW + 86400, batch_id="c-vec-one-b")
# 1.2: stronger ML-DSA parameter sets
c65, man65 = seal_one("https://voltway.example/pay/65", pq65, "pq65", "Level 65", NOW + 86400, batch_id="c-vec-65")
c87, man87 = seal_one("https://voltway.example/pay/87", pq87, "pq87", "Level 87", NOW + 86400, batch_id="c-vec-87")
lie = dict(man87, batch="c-vec-87-lie", alg="ml-dsa-44")  # batch file claims a different algorithm than the key
c87lie = c87.replace(".c-vec-87.", ".c-vec-87-lie.")
c87as44, man87as44 = seal_one("https://voltway.example/pay/87b", pq87, "pq87as44", "Wrong k=", NOW + 86400, batch_id="c-vec-87as44")
man87as44 = dict(man87as44, alg="ml-dsa-44")
manifests = {"voltway.example": {"vec-2027": manifest, "vec-forged": forged, "vec-boolsize": boolsize,
                                 "c-vec-one-a": man_a, "c-vec-one-b": man_b, "c-vec-65": man65, "c-vec-87": man87,
                                 "c-vec-87-lie": lie, "c-vec-87as44": man87as44}}
R = Resolver(local=trust, manifests={(d, b): m for d, bs in manifests.items() for b, m in bs.items()}, use_network=False)

U = "https://parking.voltway.example/pay?meter=4411"


def raw_seal(base, key, sel, label="", exp="0"):
    """Signs without the issuer-side checks, to build hostile inputs a real issuer would refuse."""
    sig = key.sign(_msg1(base, sel, exp, label))
    return base + "#~qs1." + ".".join([sel, exp, b64u(label.encode()), b64u(sig)])


trust["xn--vltway-0of.example"] = {"qr1": "ed25519:" + public_b64(other)}
trust["weak.example"] = {"qr1": "ed25519:" + b64u(bytes([1] + [0] * 31)),  # small-order (identity) public key
                        "nc": "ed25519:" + b64u(bytes([0xee] + [0xff] * 30 + [0x7f]))}  # non-canonical y = p + 1
genuine = seal_url(U, ed, "qr1", "Parking payment, meter 4411", NOW + 3600)
cases = [
    ("qs1 genuine (subdomain, key on parent)", genuine),
    ("qs1 url altered", genuine.replace("4411", "9999")),
    ("qs1 label altered", genuine.replace(genuine.split(".")[-2], "QUJD")),
    ("qs1 seal moved to another site", "https://evil.example/x#" + genuine.split("#", 1)[1]),
    ("qs1 look-alike domain with its own key", seal_url("https://voltway-support.example/login", other, "qr1", "Voltway account login")),
    ("qs1 forged with wrong key", seal_url(U, other, "qr1", "x")),
    ("qs1 expired", seal_url(U, ed, "qr1", "", NOW - 1)),
    ("qs1 revoked selector", seal_url(U, ed, "old", "")),
    ("qs1 unknown selector", seal_url(U, ed, "nope", "")),
    ("qs1 key record with wrong algorithm", seal_url(U, ed, "pqonly", "")),
    ("qs1 on pq=required domain", seal_url("https://strict.example/a", ed, "qr1", "")),
    ("qs1 keeps original fragment", seal_url("https://voltway.example/a#section-2", ed, "qr1", "x")),
    ("qs1 upper-case host", seal_url("https://VOLTWAY.example/A", ed, "qr1", "x")),
    ("unsealed", U),
    ("not a url", "WIFI:S:home;T:WPA;P:secret;;"),
    ("malformed seal", U + "#~qs1.qr1.0.AAAA"),
    ("punycode host warning", "https://xn--voltwy-cua.example/"),
    ("qs2 genuine", pq_urls[1]),
    ("qs2 url altered", pq_urls[1].replace("VEC1", "VEC2")),
    ("qs2 wrong index", pq_urls[1].replace(".vec-2027.1.", ".vec-2027.0.")),
    ("qs2 batch not published", pq_urls[1].replace(".vec-2027.", ".vec-2099.")),
    ("dual seal qs2+qs1", seal_url(pq_urls[2], ed, "qr1", "Voltway S2 #2")),
    ("qs1 with port and case-sensitive path", seal_url("https://voltway.example:8443/Pay/A?b=C", ed, "qr1", "x")),
    ("qs1 upper-case scheme", seal_url("HTTPS://voltway.example/x", ed, "qr1", "x")),
    ("qs1 seal on http url is refused by issuers; plain http unsealed", "http://voltway.example/x"),
    ("control character in url", "https://voltway.example/a\tb#~qs1.qr1.0..AAAA"),
    ("unicode label", seal_url("https://voltway.example/u", ed, "qr1", "Parkeerautomaat Groenplaats — Antwerpen ✓")),
    ("future qs3 seal is skipped when qs1 is present", seal_url("https://voltway.example/f", ed, "qr1", "x") + "~qs3.zz.whatever"),
    ("only an unknown future seal fails closed", "https://voltway.example/f#~qs3.zz.whatever"),
    ("qs2 manifest root re-signed by attacker key is rejected", pq_urls[0].replace("vec-2027", "vec-forged")),
    # 1.0.1 hardening
    ("seal outside the fragment is not a seal", genuine.replace("#~qs1.", "~qs1.")),
    ("unicode look-alike host, unsealed, warns", "https://vοltway.example/login"),
    ("sealed code with a unicode host is invalid", raw_seal("https://vοltway.example/login", other, "qr1", "Voltway login")),
    ("sealed code with a backslash in the host is invalid", raw_seal("https://voltway.example\\.evil.example/", ed, "qr1", "x")),
    ("sealed code with a percent sign in the host is invalid", raw_seal("https://voltway%2eexample/", ed, "qr1", "x")),
    ("sealed code on an IP-address host is invalid", raw_seal("https://169.254.169.254/latest/meta-data", ed, "qr1", "x")),
    ("sealed code on a loopback IP with port is invalid", raw_seal("https://127.0.0.1:8443/pay", ed, "qr1", "x")),
    ("numeric labels before a real TLD are still a domain", seal_url("https://1.2.3.voltway.example/x", ed, "qr1", "x")),
    ("label with a right-to-left override is rejected", raw_seal("https://voltway.example/b", ed, "qr1", "\u202enigol tnuocca")),
    ("label with a line break is rejected", raw_seal("https://voltway.example/b", ed, "qr1", "Pay here\nOfficial")),
    ("label with a byte-order mark is rejected", raw_seal("https://voltway.example/b", ed, "qr1", "\ufeffVoltway")),
    ("label longer than 64 characters is rejected", raw_seal("https://voltway.example/b", ed, "qr1", "x" * 65)),
    ("leading byte-order mark is not trimmed", "\ufeff" + genuine),
    # 1.0.2 hardening
    ("expiry with a leading zero is malformed", raw_seal("https://voltway.example/c", ed, "qr1", "x", "00")),
    ("batch index with a leading zero is malformed", pq_urls[1].replace(".vec-2027.1.", ".vec-2027.01.")),
    ("an extra # before the seal is not dropped", genuine.replace("4411#~qs1.", "4411##~qs1.")),
    ("seal after an original fragment keeps it", seal_url("https://voltway.example/d#top", ed, "qr1", "x")),
    ("manifest with a non-numeric size is rejected", pq_urls[1].replace(".vec-2027.", ".vec-boolsize.")),
    ("small-order public key is never trusted", "https://weak.example/a#~qs1.qr1.0.." + b64u(bytes([1] + [0] * 63))),
    ("non-canonical public key is never trusted", "https://weak.example/a#~qs1.nc.0.." + b64u(bytes([1] + [0] * 63))),
    # 1.1 default path: single code with a qs2 seal (batch of one)
    ("single qs2 code (1.1 default) verifies", one_a),
    ("single qs2 code pointed at another code's batch", one_a.replace(".c-vec-one-a.", ".c-vec-one-b.")),
    ("single qs2 code with its URL swapped for the other code's", one_a.replace("/pay/one", "/pay/two")),
    ("single qs2 code with index 1 in a batch of one", one_a.replace(".c-vec-one-a.0.", ".c-vec-one-a.1.")),
    ("single qs2 code moved to another site", "https://evil.example/pay/one#" + one_a.split("#", 1)[1]),
    ("ML-DSA-65 single code verifies", c65),
    ("ML-DSA-87 single code verifies", c87),
    ("batch file claiming another algorithm than the key is rejected", c87lie),
    ("ML-DSA-87 key published as k=ml-dsa-44 is rejected", c87as44),
    ("label of exactly 64 characters is fine", raw_seal("https://voltway.example/b", ed, "qr1", "x" * 64)),
]
out = []
for name, text in cases:
    r = verify(text, R, brands, now=NOW)
    out.append({"name": name, "input": text,
                "expect": {"status": r.status, "seal": r.seal, "signer": r.signer, "label": r.label,
                           "brand": r.brand, "url": r.url, "warnings": len(r.warnings)}})
doc = {"spec": "QR Seal 1.0.2", "now": NOW, "trust": trust, "brands": brands, "manifests": manifests,
       "note": "Implementations MUST produce the expected status for every case. "
               "Use 'trust' as the key store and 'manifests' as published batch manifests; no network.",
       "cases": out}
Path("test-vectors/qrseal-v1.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False))
for c in out: print(f"{c['expect']['status']:12s} {c['name']}")
