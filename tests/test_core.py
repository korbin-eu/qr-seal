import time
from qrseal.core import Resolver, new_key, public_b64, seal_url, verify
from qrseal.render import decode_image, qr_png

k = new_key(); evil = new_key()
R = Resolver(local={"voltway.example": {"qr1": public_b64(k)},
                    "voltway-pay.example": {"qr1": public_b64(evil)}}, use_network=False)
B = {"voltway.example": {"name": "Voltway Mobility (demo brand)"}}
U = "https://parking.voltway.example/pay?meter=4411"

def check(name, got, want):
    assert got == want, f"{name}: {got} != {want}"
    print(f"ok  {name:38s} {got}")

s = seal_url(U, k, "qr1", "Parking payment, meter 4411", int(time.time()) + 3600)
r = verify(s, R, B)
check("genuine", r.status, "VERIFIED"); assert r.url == U and r.label.startswith("Parking")
check("genuine via subdomain key lookup", r.signer, "voltway.example")
check("tampered url", verify(s.replace("4411", "9999"), R, B).status, "INVALID")
check("tampered label", verify(s.replace(s.split(".")[-2], "QUJD"), R, B).status, "INVALID")
check("seal moved to other url", verify("https://evil.com/x#" + s.split("#", 1)[1], R, B).status, "NO_KEY")
check("lookalike domain own key",
      verify(seal_url("https://parking.voltway-pay.example/pay", evil, "qr1", "Parking payment"), R, B).status, "SIGNED")
check("forged with wrong key", verify(seal_url(U, evil, "qr1", "x"), R, B).status, "INVALID")
check("unsealed", verify(U, R, B).status, "UNSEALED")
check("expired", verify(seal_url(U, k, "qr1", "", int(time.time()) - 5), R, B).status, "EXPIRED")
check("unknown selector", verify(seal_url(U, k, "old", ""), R, B).status, "NO_KEY")
R2 = Resolver(local={"voltway.example": {"qr1": ""}}, use_network=False)
check("revoked key", verify(s, R2, B).status, "NO_KEY")
check("punycode warning", bool(verify("https://xn--n-0xa.com/", R, B).warnings), True)
check("existing fragment kept",
      verify(seal_url("https://voltway.example/a#sec", k, "qr1", "x"), R, B).url, "https://voltway.example/a#sec")
check("case-insensitive host", verify(seal_url("https://VOLTWAY.example/a", k, "qr1"), R, B).status, "VERIFIED")
check("round trip through PNG", verify(decode_image(qr_png(s, "Sealed · voltway.example"))[0], R, B).status, "VERIFIED")
print("sealed length", len(s), "chars:", s)

# --- v0.2: crypto agility + downgrade protection
R3 = Resolver(local={"voltway.example": {"qr1": "mldsa44:" + public_b64(k)}}, use_network=False)
r3 = verify(s, R3, B)
check("unknown algorithm fails closed", r3.status, "NO_KEY"); assert "unsupported" in r3.warnings[-1]
R4 = Resolver(local={"voltway.example": {"qr1": public_b64(k), "_pq": "required"}}, use_network=False)
check("pq=required rejects classical seal", verify(s, R4, B).status, "INVALID")
R5 = Resolver(local={"voltway.example": {"qr1": "ed25519:" + public_b64(k)}}, use_network=False)
check("explicit ed25519 key record", verify(s, R5, B).status, "VERIFIED")
print("all tests passed")

# --- DNS record parsing (mocked resolver, no network)
import dns.resolver as _dr
class _Rec:
    def __init__(self, t): self.strings = [t.encode()]
def _fake(name, rtype, lifetime=None):
    if name == "qr1._qrseal.voltway.example":
        return [_Rec(f"v=QRS1; k=ed25519; p={public_b64(k)}")]
    raise _dr.NXDOMAIN()
_orig, _dr.resolve = _dr.resolve, _fake
RD = Resolver(use_network=True, doh="", cache_ttl=0); RD._well_known = lambda h, s: None
check("key found via DNS TXT", verify(s, RD, B).key_source, "dns")
_dr.resolve = lambda n, t, lifetime=None: [_Rec("v=QRS1; k=ed25519; p=")] if n.startswith("qr1._qrseal.") else (_ for _ in ()).throw(_dr.NXDOMAIN())
check("revoked via empty p= in DNS", verify(s, RD, B).status, "NO_KEY")
_dr.resolve = lambda n, t, lifetime=None: [_Rec(f"v=QRS1; k=ed25519; p={public_b64(k)}"), _Rec(f"v=QRS1; k=ed25519; p={public_b64(new_key())}")] if n.startswith("qr1._qrseal.") else (_ for _ in ()).throw(_dr.NXDOMAIN())
check("two key records under one name fail closed", verify(s, RD, B).status, "NO_KEY")
def _timeout(n, t, lifetime=None): raise _dr.LifetimeTimeout(timeout=1.0, errors={})
_dr.resolve = _timeout
RD._well_known = lambda h, s_: (_ for _ in ()).throw(AssertionError("must not fall back to .well-known after a DNS error"))
check("DNS timeout gives UNAVAILABLE, no fallback", verify(s, RD, B).status, "UNAVAILABLE")
# a resolver that drops big answers: the same name is asked again over DNS-over-HTTPS
import urllib.request as _ur, json as _json
class _Resp:
    def __init__(self, d): self.d = _json.dumps(d).encode()
    def read(self, n=-1): return self.d
    def __enter__(self): return self
    def __exit__(self, *a): pass
def _fake_doh(req, timeout=None, context=None):
    name = req.full_url.split("name=")[1].split("&")[0]
    if name == "qr1._qrseal.voltway.example":
        rec = f"v=QRS1; k=ed25519; p={public_b64(k)}"
        return _Resp({"Status": 0, "Answer": [{"type": 16, "data": " ".join(f'"{rec[i:i+255]}"' for i in range(0, len(rec), 255))}]})
    return _Resp({"Status": 3})
_orig_open, _ur.urlopen = _ur.urlopen, _fake_doh
RH = Resolver(use_network=True, cache_ttl=0); RH._well_known = RD._well_known
check("DoH is used by default (system DNS never asked)", verify(s, RH, B).key_source, "dns")
_ur.urlopen = lambda req, timeout=None, context=None: _Resp({"Status": 2})
RH2 = Resolver(use_network=True, cache_ttl=0); RH2._well_known = RD._well_known
_dr.resolve = lambda n, t, lifetime=None: [_Rec(f"v=QRS1; k=ed25519; p={public_b64(new_key())}")]  # a spoofing local resolver
check("DoH failing never falls back to plain DNS", verify(s, RH2, B).status, "UNAVAILABLE")
# keys and batch files are cached: a second check makes no network request
_ur.urlopen = _fake_doh
RC = Resolver(use_network=True); RC._well_known = RD._well_known
verify(s, RC, B)
_ur.urlopen = lambda *a, **k: (_ for _ in ()).throw(AssertionError("second check must come from the cache"))
check("second check served from the cache", verify(s, RC, B).key_source, "dns")
_ur.urlopen = _orig_open
_dr.resolve = _orig
print("dns tests passed")
