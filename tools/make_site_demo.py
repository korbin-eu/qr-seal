"""Build site/demo.json and site/codes/*.png: demo keys (fixed seeds), batch manifest and six demo codes."""
import hashlib, json, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from qrseal.core import Batch, seal_url, public_b64
from qrseal.render import qr_png

seed = lambda s: hashlib.sha256(s.encode()).digest()
ed = Ed25519PrivateKey.from_private_bytes(seed("qrseal-site-demo-ed25519"))
pq = MLDSA44PrivateKey.from_seed_bytes(seed("qrseal-site-demo-mldsa44"))
evil = Ed25519PrivateKey.from_private_bytes(seed("qrseal-site-demo-lookalike"))
out = Path("site")
b = Batch("demo-2027")
b.add("https://voltway.example/p/s2?sn=EU27B0007", "Voltway S2 scooter, post-quantum seal", salt=seed("salt-demo")[:16])
manifest, pq_urls = b.sign(pq, "pq1")
real = seal_url("https://voltway.example/p/s2?sn=EU27A0441", ed, "qr1", "Voltway S2 scooter, product and battery passport")
codes = [
    ("genuine", "Genuine product code", real),
    ("pq", "Post-quantum + classical seal", seal_url(pq_urls[0], ed, "qr1", "Voltway S2 scooter, post-quantum seal")),
    ("tampered", "Serial number altered", real.replace("EU27A0441", "EU27A0999")),
    ("lookalike", "Look-alike site with its own key",
     seal_url("https://voltway-support.example/login", evil, "qr1", "Voltway account login")),
    ("expired", "Expired event ticket", seal_url("https://voltway.example/expo-2025/ticket/88", ed, "qr1", "Expo 2025 visitor pass", 1767225600)),
    ("plain", "Ordinary QR code (no seal)", "https://voltway.example/p/s2?sn=EU27A0441"),
]
for slug, _, text in codes:
    (out / "codes" / f"{slug}.png").write_bytes(qr_png(text, "" if slug == "plain" else "Sealed · " + text.split("/")[2], box=6))
demo = {"trust": {"voltway.example": {"qr1": "ed25519:" + public_b64(ed), "pq1": "ml-dsa-44:" + public_b64(pq)},
                  "voltway-support.example": {"qr1": "ed25519:" + public_b64(evil)}},
        "manifests": {"voltway.example": {"demo-2027": manifest}},
        "brands": {"voltway.example": {"name": "Voltway Mobility (demo brand)"}, "korbin.eu": {"name": "Korbin"}},
        "codes": [{"slug": s, "title": t, "text": x} for s, t, x in codes]}
(out / "demo.json").write_text(json.dumps(demo, indent=1, ensure_ascii=False))
print("site demo built:", [c[0] for c in codes])
