"""1.1 defaults: new keys are ML-DSA-44 and `qrseal make` gives a post-quantum qs2 seal."""
import contextlib, io, json, os, sys, tempfile
from pathlib import Path

home = tempfile.mkdtemp(); os.environ["QRSEAL_HOME"] = home
from qrseal import cli, store
from qrseal.core import Resolver, alg_of, seal_one, new_key, new_pq_key, parse, verify

def check(name, got, want):
    assert got == want, f"{name}: {got} != {want}"
    print(f"ok  {name:44s} {got}")

def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try: cli.main(list(argv))
        except SystemExit as e:
            if e.code not in (0, None): raise
    return out.getvalue(), err.getvalue()

def resolver():
    return Resolver(local=store.load_json("trust.json", {}), manifests=store.manifests(), use_network=False)

# keygen without flags: ML-DSA-44 under selector pq1
o, _ = run("keygen", "voltway.example")
check("keygen default algorithm", alg_of(store.load_key("voltway.example", "pq1")), "ml-dsa-44")
assert "k=ml-dsa-44" in o

# make without --selector: qs2 seal in a batch of one, manifest written for publishing
pub = Path(tempfile.mkdtemp())
o, e = run("make", "https://voltway.example/pay", "--domain", "voltway.example", "--label", "Parking", "--publish-dir", str(pub))
url = o.strip().splitlines()[0]
check("make default seal format", "~qs2.pq1." in url and "~qs1." not in url, True)
files = list((pub / ".well-known" / "qrseal" / "batch").glob("*.json"))
check("manifest written", len(files), 1)
m = json.loads(files[0].read_text()); check("manifest size", m["size"], 1); check("manifest alg", m["alg"], "ml-dsa-44")
r = verify(url, resolver(), {})
check("default code verifies", r.status, "SIGNED"); assert r.post_quantum

# legacy path still works when asked for
run("keygen", "voltway.example", "--classical")
check("--classical algorithm", alg_of(store.load_key("voltway.example", "qr1")), "ed25519")
o, e = run("make", "https://voltway.example/pay", "--domain", "voltway.example", "--selector", "qr1")
check("classical make gives qs1", "~qs1.qr1." in o, True); assert "post-quantum" in e

# library helper
u, man = seal_one("https://voltway.example/x", new_key(), "qr1")
check("seal_one ed25519 -> no manifest", man, None)
u, man = seal_one("https://voltway.example/x", new_pq_key(), "pq1")
check("seal_one ml-dsa -> batch of one", man["size"], 1)
from qrseal.core import new_batch_id, ID_RE
ids = [new_batch_id() for _ in range(20000)]
check("20,000 batch ids, no duplicates", len(set(ids)), 20000)
check("batch ids are valid ids", all(ID_RE.match(i) for i in ids), True)
print("all default tests passed")
