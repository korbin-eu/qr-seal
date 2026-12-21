<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal"><img src="assets/hero.png" alt="QR Seal by Korbin: verifiable QR codes that still work in every camera app" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal/actions/workflows/ci.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/korbin-eu/qr-seal/ci.yml?branch=main&style=flat-square&label=tests&labelColor=0A0D12&color=3DD68C"></a>
  <a href="SPEC.md"><img alt="spec: draft v0.2" src="https://img.shields.io/badge/spec-draft%20v0.2-FFD34E?style=flat-square&labelColor=0A0D12"></a>
  <a href="LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
  <img alt="python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-95A0AF?style=flat-square&labelColor=0A0D12">
  <a href="https://korbin.eu"><img alt="by Korbin" src="https://img.shields.io/badge/by-KORBIN-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
</p>

<p align="center"><b>An open standard by <a href="https://korbin.eu">Korbin</a>, an EU-based software studio.</b><br>
<a href="SPEC.md">Specification</a> · <a href="#quick-start">Quick start</a> · <a href="#verified-brands">Verified brands</a> · <a href="SECURITY.md">Security</a></p>

---

# QR Seal

A normal QR code can't tell you who made it, so a sticker over a parking meter or a
code in a phishing email looks exactly like the real thing. QR Seal adds a digital
signature to the link inside the code. Every existing scanner still opens it as usual.
A scanner that understands QR Seal checks the signature against a key the issuer
publishes in DNS, and shows who made the code *before* anything opens:

| Verdict | Meaning |
|---|---|
| ✅ **Verified: Voltway Mobility** | Valid seal from a domain with a verified brand |
| 🟠 **Signed by example.com** | Valid seal, but nobody has checked who owns the domain |
| ⚪ **Unverified code** | Ordinary QR code, no seal |
| ❌ **Altered / expired / key revoked** | Don't trust it |

## How it works

```
https://voltway.example/p/s2?sn=EU27A0441#~qs1.<selector>.<expiry>.<label>.<signature>
```

1. The seal sits in the URL fragment (after `#`). Fragments are never sent to the server,
   so legacy scanners and websites are unaffected.
2. The issuer publishes an Ed25519 public key as a DNS TXT record, like DKIM for email:
   `qr1._qrseal.voltway.example  "v=QRS1; k=ed25519; p=<base64url key>"`
3. The key is looked up under the URL's own domain, so a seal can't be copied onto
   another link.
4. An optional spoken label ("Parking payment, meter 4411") lets screen readers say what
   a code is before it opens.

Full details: [SPEC.md](SPEC.md) (draft v0.2).

## Demo

<p align="center">
  <img src="assets/studio.png" alt="QR Seal studio: five demo codes and their verdicts" width="68%">&nbsp;&nbsp;
  <img src="assets/scanner.png" alt="QR Seal phone scanner showing a verified code" width="24%">
</p>

The studio makes sealed codes and shows how five kinds of code are judged. The phone scanner
reads a code, shows the verdict and reads it aloud. Demo brands use the reserved `.example` domain.

## Quick start

```bash
pip install -e .
qrseal keygen example.com --selector qr1          # prints the DNS record to publish
qrseal make https://example.com/pay --domain example.com --selector qr1 \
       --label "Parking payment" --days 365 -o code.png
qrseal verify code.png                            # or a pasted link
python -m qrseal.server --port 8878               # demo studio at / and phone scanner at /scan
python tests/test_core.py
```

Keys, the local trust store and the demo brand registry live in `~/.qrseal`
(private keys are `chmod 600`). Never put signing keys on a public web server.

## Status

- **v0.2 (this repo):** reference library (Python), CLI, demo web app, 20 security tests.
  Algorithm-agile key records and a `pq=required` flag that blocks classical seals
  for domains that have moved to post-quantum.
- **Next:** JavaScript verifier, public verify page, `qs2` post-quantum batch seals
  (Merkle tree signed with ML-DSA). See the roadmap in [SPEC.md](SPEC.md).

This is a draft standard. Expect breaking changes before v1.0.

## Verified brands

Domain verification is free and always will be: publishing the DNS key is the proof.
Brand verification (the green "Verified: <brand>" badge) is a paid service run by Korbin,
covering a legal-entity check and a yearly re-check. Details will follow on
[korbin.eu](https://korbin.eu).

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Licence and trademarks

Code and spec: [MIT](LICENSE) © 2026 Korbin. The Korbin name, wordmark and Corvus mark are
Korbin's brand assets and are not covered by the MIT licence.
"QR Code" is a registered trademark of DENSO WAVE INCORPORATED. QR Seal is not
affiliated with or endorsed by DENSO WAVE.

## Third-party code

- `qrseal/static/jsQR.js`: [jsQR](https://github.com/cozmo/jsQR) 1.4.0, Apache License 2.0.
- `qrseal/static/fonts/`: Space Grotesk, Space Mono and Sora (subset), SIL Open Font License 1.1.

---

<p align="center"><sub><b>KORBIN</b> · We build the system your idea runs on. · <a href="https://korbin.eu">korbin.eu</a></sub></p>
