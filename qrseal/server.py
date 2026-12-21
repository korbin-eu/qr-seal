"""QR Seal demo server: studio (make codes) + phone scanner. stdlib only.

  python -m qrseal.server --host 127.0.0.1 --port 8877
"""
from __future__ import annotations
import argparse
import base64
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import store
from .core import Batch, Resolver, alg_of, seal_one, seal_url, verify
from .render import decode_image, qr_png, qr_version

STATIC = Path(__file__).parent / "static"
DEMO_DOMAIN, LOOKALIKE = "voltway.example", "voltway-support.example"


def ensure_demo():
    have = set(store.list_keys())
    if (DEMO_DOMAIN, "demo") not in have:
        store.publish_local(DEMO_DOMAIN, "demo", store.keygen(DEMO_DOMAIN, "demo"))
        store.add_brand(DEMO_DOMAIN, "Voltway Mobility (demo brand)")
    if (LOOKALIKE, "demo") not in have:
        store.publish_local(LOOKALIKE, "demo", store.keygen(LOOKALIKE, "demo"))
    if (DEMO_DOMAIN, "pq") not in have:
        key = store.keygen(DEMO_DOMAIN, "pq", pq=True)
        store.publish_local(DEMO_DOMAIN, "pq", key)
        b = Batch("demo-2027")
        b.add("https://voltway.example/p/s2?sn=EU27B0007", "Voltway S2 scooter, post-quantum seal")
        manifest, urls = b.sign(key, "pq")
        store.save_manifest(DEMO_DOMAIN, manifest)
        store.save_json("demo-pq.json", {"url": seal_url(urls[0], store.load_key(DEMO_DOMAIN, "demo"), "demo",
                                                          "Voltway S2 scooter, post-quantum seal")})


def demos():
    k = store.load_key(DEMO_DOMAIN, "demo")
    ev = store.load_key(LOOKALIKE, "demo")
    real = seal_url("https://voltway.example/p/s2?sn=EU27A0441", k, "demo",
                    "Voltway S2 scooter, product and battery passport")
    pq = store.load_json("demo-pq.json", {}).get("url", real)
    return [
        ("genuine", "Genuine product code", real),
        ("pq", "Post-quantum + classical seal", pq),
        ("tampered", "Serial number altered", real.replace("EU27A0441", "EU27A0999")),
        ("lookalike", "Look-alike site with its own key",
         seal_url("https://voltway-support.example/login", ev, "demo", "Voltway account login")),
        ("expired", "Expired event ticket",
         seal_url("https://voltway.example/expo-2025/ticket/88", k, "demo", "Expo 2025 visitor pass",
                  int(time.time()) - 86400 * 30)),
        ("plain", "Ordinary QR code (no seal)", "https://voltway.example/p/s2?sn=EU27A0441"),
    ]


def ctx():
    return (Resolver(local=store.load_json("trust.json", {}), manifests=store.manifests(), use_network=True),
            store.load_json("brands.json", {}))


class H(BaseHTTPRequestHandler):
    server_version = "qrseal/0.1"

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/studio"):
            return self._send(200, (STATIC / "studio.html").read_bytes(), "text/html; charset=utf-8")
        if p == "/scan":
            return self._send(200, (STATIC / "scan.html").read_bytes(), "text/html; charset=utf-8")
        if p.startswith("/static/"):
            f = (STATIC / p[len("/static/"):].lstrip("/")).resolve()
            if f.is_relative_to(STATIC.resolve()) and f.is_file():
                ct = {"js": "text/javascript", "css": "text/css", "woff2": "font/woff2"}.get(f.suffix[1:], "application/octet-stream")
                return self._send(200, f.read_bytes(), ct + "; charset=utf-8")
        if p == "/api/demos":
            out = []
            for slug, title, text in demos():
                r = verify(text, *ctx())
                out.append({"slug": slug, "title": title, "text": text, "result": r.to_dict(),
                            "png": "/qr/" + slug + ".png"})
            return self._send(200, out)
        if p.startswith("/qr/") and p.endswith(".png"):
            slug = p[4:-4]
            for s, _, text in demos():
                if s == slug:
                    cap = "" if s == "plain" else f"Sealed · {verify(text, *ctx()).host or ''}"
                    return self._send(200, qr_png(text, cap), "image/png")
        if p == "/api/keys":
            b = store.load_json("brands.json", {})
            # post-quantum keys first, so the studio signs with ML-DSA-44 by default
            ks = sorted(store.list_keys(), key=lambda k: (not alg_of(store.load_key(*k)).startswith("ml-dsa"), k[0] not in b, k))
            return self._send(200, [f"{d}|{s}" for d, s in ks])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 8_000_000:
            return self._send(413, {"error": "too large"})
        raw = self.rfile.read(n)
        p = self.path.split("?")[0]
        try:
            if p == "/api/verify":
                text = json.loads(raw)["text"]
                return self._send(200, verify(text, *ctx()).to_dict())
            if p == "/api/decode":
                codes = decode_image(raw)
                if not codes:
                    return self._send(200, {"status": "NO_CODE", "headline": "No QR code found in the photo"})
                return self._send(200, verify(codes[0], *ctx()).to_dict())
            if p == "/api/make":
                d = json.loads(raw)
                dom, sel = d["key"].split("|")
                if (dom, sel) not in set(store.list_keys()):
                    raise ValueError("unknown key")
                exp = int(time.time() + float(d["days"]) * 86400) if d.get("days") else None
                sealed, manifest = seal_one(d["url"], store.load_key(dom, sel), sel, d.get("label", ""), exp)
                if manifest:  # qs2: keep the batch manifest so the local verifier can check it
                    store.save_manifest(dom, manifest)
                png = qr_png(sealed, f"Sealed · {dom}")
                return self._send(200, {
                    "sealed": sealed, "png": "data:image/png;base64," + base64.b64encode(png).decode(),
                    "version_plain": qr_version(d["url"]), "version_sealed": qr_version(sealed),
                    "result": verify(sealed, *ctx()).to_dict()})
        except Exception as e:  # demo server: report, don't crash
            return self._send(400, {"error": str(e)})
        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8877)
    a = ap.parse_args()
    ensure_demo()
    print(f"QR Seal demo on http://{a.host}:{a.port}", flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
