"""Public append-only brand log: chaining, replay rules and the audit against a signed registry."""
import json, sys, tempfile, hashlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from qrseal.core import public_b64
from qrseal.registry import append_log, replay_log, sign_registry, audit, MAX_DAYS

key = MLDSA87PrivateKey.from_seed_bytes(hashlib.sha256(b"log-test").digest())
keys = {"t": "ml-dsa-87:" + public_b64(key)}
T = 1798761600
n = 0


def bad(fn, why):
    global n
    try:
        fn()
    except ValueError:
        n += 1
        return
    raise AssertionError("accepted: " + why)


with tempfile.TemporaryDirectory() as d:
    log = Path(d) / "log.jsonl"
    append_log(log, "add", "korbin.eu", name="Korbin", entity="BE0000000000", now=T)
    append_log(log, "add", "Voltway.example", name="Voltway", now=T + 10)
    append_log(log, "rename", "voltway.example", name="Voltway Mobility", now=T + 20)
    brands, st = replay_log(log.read_text())
    assert brands == {"korbin.eu": {"name": "Korbin"}, "voltway.example": {"name": "Voltway Mobility"}}, brands
    assert st["size"] == 3; n += 1
    bad(lambda: append_log(log, "add", "korbin.eu", name="Korbin again", now=T + 30), "double add")
    bad(lambda: append_log(log, "remove", "nobody.example", now=T + 30), "remove unknown")
    bad(lambda: append_log(log, "add", "x.example", name="Evil\u202eKorbin", now=T + 30), "bidi in name")
    bad(lambda: append_log(log, "add", "x.example", name="   ", now=T + 30), "empty name")
    bad(lambda: append_log(log, "add", "x.example/../", name="X", now=T + 30), "bad domain")
    bad(lambda: append_log(log, "add", "x.example", name="X", now=T - 100), "time backwards")
    assert replay_log(log.read_text())[1] == st; n += 1  # refused appends left the file alone
    lines = log.read_text().splitlines()
    bad(lambda: replay_log("\n".join([lines[0], lines[2]]) + "\n"), "entry dropped from the middle")
    bad(lambda: replay_log("\n".join([lines[0], lines[1].replace("Voltway", "Voltwax"), lines[2]]) + "\n"), "entry edited")
    bad(lambda: replay_log("\n".join([lines[1], lines[0]]) + "\n"), "entries reordered")
    signed = sign_registry(brands, key, "t", 30, now=T + 100, log=st)
    assert "3 brands" not in audit(log.read_text(), signed, now=T + 200, keys=keys); n += 1
    other = sign_registry(dict(brands, **{"evil.example": {"name": "Korbin"}}), key, "t", 30, now=T + 100, log=st)
    bad(lambda: audit(log.read_text(), other, now=T + 200, keys=keys), "brand not in the log")
    stale = sign_registry(brands, key, "t", 30, now=T + 100, log={"size": 2, "head": st["head"]})
    bad(lambda: audit(log.read_text(), stale, now=T + 200, keys=keys), "wrong log pointer")
    append_log(log, "remove", "voltway.example", reason="demo ended", now=T + 300)
    bad(lambda: audit(log.read_text(), signed, now=T + 400, keys=keys), "removal not yet signed")
    bad(lambda: sign_registry(brands, key, "t", MAX_DAYS + 1), "validity too long")
print(f"registry log: {n} checks passed")
