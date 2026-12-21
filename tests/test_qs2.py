"""qs2 post-quantum batch seals and dual seals."""
import time
from qrseal.core import (Batch, Resolver, new_key, new_pq_key, public_b64, seal_url, verify, parse)

ed, pq, evil_pq = new_key(), new_pq_key(), new_pq_key()
B = {"voltway.example": {"name": "Voltway Mobility"}}

def check(name, got, want):
    assert got == want, f"{name}: {got} != {want}"
    print(f"ok  {name:44s} {got}")

b = Batch("launch-2027")
for i in range(5):
    b.add(f"https://voltway.example/p/s2?sn=EU27A{i:04d}", label=f"Voltway S2 #{i}")
manifest, urls = b.sign(pq, "pq1")
R = Resolver(local={"voltway.example": {"pq1": "ml-dsa-44:" + public_b64(pq), "qr1": public_b64(ed)}},
             manifests={("voltway.example", "launch-2027"): manifest}, use_network=False)

u = urls[3]
print("qs2 sealed length", len(u), u)
r = verify(u, R, B)
check("qs2 genuine", r.status, "VERIFIED"); assert r.post_quantum and r.seal == "qs2" and r.label == "Voltway S2 #3"
check("qs2 tampered url", verify(u.replace("A0003", "A0004"), R, B).status, "INVALID")
check("qs2 wrong index", verify(u.replace(".launch-2027.3.", ".launch-2027.2."), R, B).status, "INVALID")
check("qs2 index out of range", verify(u.replace(".launch-2027.3.", ".launch-2027.z."), R, B).status, "INVALID")
bad = dict(manifest); bad["leaves"] = list(manifest["leaves"]); bad["leaves"][0] = bad["leaves"][1]
R_bad = Resolver(local=R.local, manifests={("voltway.example", "launch-2027"): bad}, use_network=False)
check("qs2 manifest leaf swapped", verify(u, R_bad, B).status, "INVALID")
b2 = Batch("launch-2027"); [b2.add(f"https://voltway.example/p/s2?sn=EU27A{i:04d}") for i in range(5)]
forged, _ = b2.sign(evil_pq, "pq1")
R_forged = Resolver(local=R.local, manifests={("voltway.example", "launch-2027"): forged}, use_network=False)
check("qs2 manifest signed by other key", verify(u, R_forged, B).status, "INVALID")
R_none = Resolver(local=R.local, use_network=False)
check("qs2 manifest unavailable", verify(u, R_none, B).status, "UNAVAILABLE")
R_wrongalg = Resolver(local={"voltway.example": {"pq1": public_b64(ed)}}, manifests=R.manifests, use_network=False)
check("qs2 with ed25519 key fails closed", verify(u, R_wrongalg, B).status, "NO_KEY")

# dual seals: qs2 + qs1 on the same code
dual = seal_url(u, ed, "qr1", "Voltway S2 #3")
print("dual sealed length", len(dual))
base, seals = parse(dual)
check("dual parses two seals", [s["v"] for s in seals], ["qs2", "qs1"])
check("dual verifies via qs2", verify(dual, R, B).seal, "qs2")
check("dual falls back to qs1 offline", verify(dual, R_none, B).seal, "qs1")
check("dual offline status", verify(dual, R_none, B).status, "VERIFIED")
R_pq = Resolver(local={"voltway.example": {**R.local["voltway.example"], "_pq": "required"}}, use_network=False)
check("dual offline + pq=required blocks qs1", verify(dual, R_pq, B).status, "INVALID")
check("dual tampered url", verify(dual.replace("A0003", "A0009"), R, B).status, "INVALID")
check("duplicate seal type rejected", verify(dual + dual[dual.index("~qs1."):], R, B).status, "INVALID")

# expiry
b3 = Batch("old", expires=int(time.time()) - 10); b3.add("https://voltway.example/x")
m3, u3 = b3.sign(pq, "pq1")
R3 = Resolver(local=R.local, manifests={("voltway.example", "old"): m3}, use_network=False)
check("qs2 expired batch", verify(u3[0], R3, B).status, "EXPIRED")
print("qs2 tests passed")
