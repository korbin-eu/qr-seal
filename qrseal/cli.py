"""qrseal command line.

  qrseal keygen  example.com [--selector pq1] [--classical] [--brand "Example Ltd"]
  qrseal make    https://example.com/x --domain example.com [--selector pq1] --label "..." [--days 365] [-o code.png] [--publish-dir .]
  qrseal batch   urls.txt --domain example.com --selector pq1 --id launch-2027 [--dual qr1] [--days 365] -o out/
  qrseal verify  <url | image.png> [--offline] [--json] [--system-dns]
  qrseal revoke  example.com --selector qr1
"""
from __future__ import annotations
import argparse
import csv
import json
import sys
import time
from pathlib import Path

from . import __version__, store
from .core import Batch, Resolver, alg_of, dns_record, public_b64, seal_one, seal_url, verify


def resolver(offline=False, system_dns=False):
    r = Resolver(local=store.load_json("trust.json", {}), manifests=store.manifests(), use_network=not offline)
    if system_dns:
        r.doh = ""  # plain DNS via the system resolver: only on trusted networks
    return r


def _read_rows(path: Path):
    """Lines of 'url' or 'url,label' (CSV)."""
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if row and row[0].strip() and not row[0].startswith("#"):
                yield row[0].strip(), (row[1].strip() if len(row) > 1 else "")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="qrseal", description="QR Seal: verifiable QR codes. An open standard by Korbin.")
    ap.add_argument("--version", action="version", version=f"qrseal {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create a signing key and print the DNS record to publish")
    k.add_argument("domain"); k.add_argument("--selector", help="default: pq1 (qr1 with --classical)")
    k.add_argument("--classical", action="store_true",
                   help="legacy Ed25519 key for qs1 seals (default: ML-DSA for post-quantum qs2 seals)")
    k.add_argument("--pq", action="store_true", help=argparse.SUPPRESS)  # the default since 1.1
    k.add_argument("--level", choices=["44", "65", "87"], default="44",
                   help="ML-DSA parameter set (default 44; 87 is the CNSA 2.0 level, same code size, bigger DNS record)")
    k.add_argument("--brand", help="also mark as a verified brand in the local demo registry")
    m = sub.add_parser("make", help="seal one URL (qs2 post-quantum with an ML-DSA key, qs1 with a legacy Ed25519 key)")
    m.add_argument("url"); m.add_argument("--domain", required=True); m.add_argument("--selector", default="pq1")
    m.add_argument("--label", default=""); m.add_argument("--days", type=int); m.add_argument("-o", "--out")
    m.add_argument("--publish-dir", default=".", help="where to write the batch manifest for a qs2 seal (default: .)")
    b = sub.add_parser("batch", help="seal many URLs at once with a post-quantum batch seal (qs2)")
    b.add_argument("file", help="text/CSV file: url[,label] per line")
    b.add_argument("--domain", required=True); b.add_argument("--selector", default="pq1")
    b.add_argument("--id", required=True, help="batch id, [a-z0-9-]{1,32}")
    b.add_argument("--dual", metavar="QS1_SELECTOR", help="also add an offline qs1 seal with this Ed25519 key")
    b.add_argument("--days", type=int); b.add_argument("-o", "--out", required=True)
    v = sub.add_parser("verify", help="check a sealed URL or a photo of a QR code")
    v.add_argument("target"); v.add_argument("--offline", action="store_true"); v.add_argument("--json", action="store_true")
    v.add_argument("--system-dns", action="store_true", help="look keys up with the system resolver instead of DNS-over-HTTPS (trusted networks only)")
    r = sub.add_parser("revoke", help="revoke a key in the local trust store")
    r.add_argument("domain"); r.add_argument("--selector", required=True)
    g = sub.add_parser("registry", help="sign or check a brand registry file (the list behind green verdicts)")
    g.add_argument("action", choices=["sign", "check", "log", "audit"],
                   help="sign LOG.jsonl|brands.json; check REGISTRY; log LOG add|rename|remove DOMAIN; audit LOG REGISTRY")
    g.add_argument("file"); g.add_argument("rest", nargs="*")
    g.add_argument("--domain", default="korbin.eu"); g.add_argument("--selector", default="brands")
    g.add_argument("--key-id", default="korbin-2026"); g.add_argument("--days", type=int, default=30); g.add_argument("-o", "--out")
    g.add_argument("--name", help="log add/rename: brand name to show"); g.add_argument("--entity", help="log: company id, e.g. BE0123456789 or LEI:...")
    g.add_argument("--evidence", help="log: review dossier file (its sha256 is logged)"); g.add_argument("--reason", help="log remove: why")
    a = ap.parse_args(argv)

    if a.cmd == "keygen":
        if a.classical and a.pq:
            sys.exit("choose --classical or the default post-quantum key, not both")
        pq = not a.classical
        a.selector = a.selector or ("pq1" if pq else "qr1")
        key = store.keygen(a.domain, a.selector, pq=pq, alg=f"ml-dsa-{a.level}")
        store.publish_local(a.domain, a.selector, key)
        if a.brand:
            store.add_brand(a.domain, a.brand)
        print(f"{alg_of(key)} key created for {a.domain} (selector {a.selector}) and added to the local trust store.\n")
        print("Publish ONE of these so any scanner in the world can verify:")
        print(f"  DNS TXT  {a.selector}._qrseal.{a.domain}  \"{dns_record(key)}\"")
        if pq:
            size = {"ml-dsa-44": "1.8", "ml-dsa-65": "2.6", "ml-dsa-87": "3.5"}[alg_of(key)]
            print(f"           (this record is ~{size} kB: split it into 255-byte strings; DNS-over-HTTPS handles it)")
        print(f"  HTTPS    https://{a.domain}/.well-known/qrseal.json")
        print("           " + json.dumps({"keys": {a.selector: f"{alg_of(key)}:" + public_b64(key)}}))
        if not pq:
            print("\nEd25519 is a legacy, classical key. Use it only for dual seals next to a post-quantum")
            print("qs2 seal, and add \"; pq=required\" to its record once your codes carry qs2 seals.")
        else:
            print("\nAlready have a classical (Ed25519) key? Once your codes carry qs2 seals, add \"; pq=required\"")
            print("to that key's record (for example qr1._qrseal." + a.domain + "). That stops anyone from stripping the qs2 seal")
            print("and relying on the classical one alone. On this ML-DSA record it would have no effect.")
    elif a.cmd == "make":
        from .render import qr_png, qr_version
        key = store.load_key(a.domain, a.selector)
        exp = int(time.time() + a.days * 86400) if a.days else None
        sealed, manifest = seal_one(a.url, key, a.selector, a.label, exp)
        print(sealed)
        if manifest:
            wk = Path(a.publish_dir) / ".well-known" / "qrseal" / "batch"; wk.mkdir(parents=True, exist_ok=True)
            mf = wk / f"{manifest['batch']}.json"
            if mf.exists():  # never overwrite another code's published manifest
                sys.exit(f"{mf} already exists; not overwriting it")
            mf.write_text(json.dumps(manifest, separators=(",", ":")))
            store.save_manifest(a.domain, manifest)
            print(f"Post-quantum qs2 seal ({alg_of(key).upper()}). Publish {mf} at "
                  f"https://{a.domain}/.well-known/qrseal/batch/{manifest['batch']}.json", file=sys.stderr)
            print("To seal many codes with one signature, use: qrseal batch", file=sys.stderr)
        else:
            print("Note: this is a classical qs1 seal (Ed25519). New codes should use a post-quantum key:"
                  f" qrseal keygen {a.domain}", file=sys.stderr)
        print(f"({len(sealed)} chars, QR version {qr_version(sealed)} vs {qr_version(a.url)} unsealed)", file=sys.stderr)
        if a.out:
            Path(a.out).write_bytes(qr_png(sealed, f"Sealed · {a.domain}"))
            print(f"wrote {a.out}", file=sys.stderr)
    elif a.cmd == "batch":
        from .render import qr_png
        key = store.load_key(a.domain, a.selector)
        exp = int(time.time() + a.days * 86400) if a.days else None
        bt = Batch(a.id, expires=exp)
        rows = list(_read_rows(Path(a.file)))
        for url, label in rows:
            bt.add(url, label)
        manifest, urls = bt.sign(key, a.selector)
        if a.dual:
            ed = store.load_key(a.domain, a.dual)
            urls = [seal_url(u, ed, a.dual, label, exp) for u, (_, label) in zip(urls, rows)]
        out = Path(a.out); (out / "codes").mkdir(parents=True, exist_ok=True)
        wk = out / ".well-known" / "qrseal" / "batch"; wk.mkdir(parents=True, exist_ok=True)
        (wk / f"{a.id}.json").write_text(json.dumps(manifest, separators=(",", ":")))
        (out / "urls.txt").write_text("\n".join(urls) + "\n")
        for i, u in enumerate(urls):
            (out / "codes" / f"{a.id}-{i:05d}.png").write_bytes(qr_png(u, f"Sealed · {a.domain}"))
        store.save_manifest(a.domain, manifest)
        print(f"Sealed {len(urls)} codes in batch '{a.id}' ({alg_of(key).upper()}, one signature for the whole batch).")
        print(f"Publish {wk / (a.id + '.json')} at https://{a.domain}/.well-known/qrseal/batch/{a.id}.json")
        print(f"Codes: {out / 'codes'}   URLs: {out / 'urls.txt'}")
    elif a.cmd == "verify":
        t = a.target
        if Path(t).is_file():
            from .render import decode_image
            codes = decode_image(Path(t).read_bytes())
            if not codes:
                sys.exit("no QR code found in image")
            t = codes[0]
        res = verify(t, resolver(a.offline, a.system_dns), store.load_json("brands.json", {}))
        if a.json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            pq = " (post-quantum)" if res.post_quantum else ""
            print(("✅ " if res.safe_to_open else "⚠️  ") + res.headline() + pq)
            if res.label: print("   " + res.label)
            print("   → " + res.url)
            for w in res.warnings: print("   ! " + w)
        sys.exit(0 if res.safe_to_open else 2)
    elif a.cmd == "registry":
        from . import registry
        if a.action == "sign":
            text = Path(a.file).read_text()
            if a.file.endswith(".jsonl"):
                brands, state = registry.replay_log(text)
            else:
                brands, state = json.loads(text), None
            signed = registry.sign_registry(brands, store.load_key(a.domain, a.selector), a.key_id, a.days, log=state)
            out = json.dumps(signed, ensure_ascii=False, separators=(",", ":"))
            Path(a.out).write_text(out) if a.out else print(out)
            print(f"Signed {len(brands)} brands with {a.domain}/{a.selector} ({a.key_id}), valid {a.days} days"
                  + (f", log size {state['size']}." if state else "."), file=sys.stderr)
        elif a.action == "check":
            try:
                brands = registry.load_registry(json.loads(Path(a.file).read_text()))
            except ValueError as e:
                sys.exit(f"INVALID registry: {e}")
            print(f"Valid registry: {len(brands)} brands: " + ", ".join(f"{d} ({v['name']})" for d, v in sorted(brands.items())))
        elif a.action == "log":
            if len(a.rest) != 2 or a.rest[0] not in registry.ACTIONS:
                sys.exit("usage: qrseal registry log LOG.jsonl add|rename|remove DOMAIN [--name N] [--entity E] [--evidence FILE] [--reason R]")
            import hashlib
            ev = hashlib.sha256(Path(a.evidence).read_bytes()).hexdigest() if a.evidence else None
            try:
                e = registry.append_log(a.file, a.rest[0], a.rest[1], name=a.name, entity=a.entity, evidence=ev, reason=a.reason)
            except ValueError as err:
                sys.exit(f"refused: {err}")
            print(f"Logged #{e['seq']}: {e['action']} {e['domain']}" + (f" as {e['name']!r}" if "name" in e else ""))
        else:
            if len(a.rest) != 1:
                sys.exit("usage: qrseal registry audit LOG.jsonl REGISTRY.json")
            try:
                print("Audit OK: " + registry.audit(Path(a.file).read_text(), json.loads(Path(a.rest[0]).read_text())))
            except ValueError as e:
                sys.exit(f"AUDIT FAILED: {e}")
    elif a.cmd == "revoke":
        store.revoke(a.domain, a.selector)
        print(f"Revoked {a.selector} for {a.domain} in the local trust store "
              f"(publish an empty p= in DNS to revoke worldwide).")


if __name__ == "__main__":
    main()
