"""qrseal command line.

  qrseal keygen  voltway.example --selector qr2026 [--brand "Voltway Mobility (demo brand)"]
  qrseal make    https://voltway.example/x --domain voltway.example --selector qr2026 --label "..." [--days 365] [-o code.png]
  qrseal verify  <url | image.png>
"""
from __future__ import annotations
import argparse
import json
import sys
import time
from pathlib import Path

from . import store
from .core import Resolver, dns_record, public_b64, seal_url, verify
from .render import decode_image, qr_png, qr_version


def resolver(offline=False):
    return Resolver(local=store.load_json("trust.json", {}), use_network=not offline)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="qrseal")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("domain"); k.add_argument("--selector", default="qr1")
    k.add_argument("--brand", help="also mark as verified brand in the local demo registry")
    m = sub.add_parser("make"); m.add_argument("url"); m.add_argument("--domain", required=True)
    m.add_argument("--selector", default="qr1"); m.add_argument("--label", default="")
    m.add_argument("--days", type=int); m.add_argument("-o", "--out")
    v = sub.add_parser("verify"); v.add_argument("target"); v.add_argument("--offline", action="store_true")
    v.add_argument("--json", action="store_true")
    r = sub.add_parser("revoke"); r.add_argument("domain"); r.add_argument("--selector", default="qr1")
    a = ap.parse_args(argv)

    if a.cmd == "keygen":
        key = store.keygen(a.domain, a.selector)
        store.publish_local(a.domain, a.selector, key)
        if a.brand:
            store.add_brand(a.domain, a.brand)
        print(f"Key created for {a.domain} (selector {a.selector}) and added to the local trust store.\n")
        print("Publish ONE of these so any scanner in the world can verify:")
        print(f"  DNS TXT  {a.selector}._qrseal.{a.domain}  \"{dns_record(key)}\"")
        print(f"  HTTPS    https://{a.domain}/.well-known/qrseal.json")
        print("           " + json.dumps({"keys": {a.selector: "ed25519:" + public_b64(key)}}))
    elif a.cmd == "make":
        key = store.load_key(a.domain, a.selector)
        exp = int(time.time() + a.days * 86400) if a.days else None
        sealed = seal_url(a.url, key, a.selector, a.label, exp)
        print(sealed)
        print(f"({len(sealed)} chars, QR version {qr_version(sealed)} vs {qr_version(a.url)} unsealed)",
              file=sys.stderr)
        if a.out:
            Path(a.out).write_bytes(qr_png(sealed, f"Sealed · {a.domain}"))
            print(f"wrote {a.out}", file=sys.stderr)
    elif a.cmd == "verify":
        t = a.target
        if Path(t).is_file():
            codes = decode_image(Path(t).read_bytes())
            if not codes:
                sys.exit("no QR code found in image")
            t = codes[0]
        res = verify(t, resolver(a.offline), store.load_json("brands.json", {}))
        if a.json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(("✅ " if res.safe_to_open else "⚠️  ") + res.headline())
            if res.label: print("   " + res.label)
            print("   → " + res.url)
            for w in res.warnings: print("   ! " + w)
        sys.exit(0 if res.safe_to_open else 2)
    elif a.cmd == "revoke":
        store.revoke(a.domain, a.selector)
        print(f"Revoked {a.selector} for {a.domain} in the local trust store "
              f"(publish an empty p= in DNS to revoke worldwide).")


if __name__ == "__main__":
    main()
