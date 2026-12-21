"""Run the shared conformance vectors against the Python implementation."""
import json
from pathlib import Path
from qrseal.core import Resolver, verify

doc = json.loads((Path(__file__).parent.parent / "test-vectors" / "qrseal-v1.json").read_text())
R = Resolver(local=doc["trust"], use_network=False,
             manifests={(d, b): m for d, bs in doc["manifests"].items() for b, m in bs.items()})
fails = 0
for c in doc["cases"]:
    r = verify(c["input"], R, doc["brands"], now=doc["now"])
    e = c["expect"]
    got = {"status": r.status, "seal": r.seal, "signer": r.signer, "label": r.label, "brand": r.brand,
           "url": r.url, "warnings": len(r.warnings)}
    if got != e:
        fails += 1
        print("FAIL", c["name"], got, e)
print(f"vectors: {len(doc['cases']) - fails}/{len(doc['cases'])} passed")
assert fails == 0
