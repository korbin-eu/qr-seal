<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal"><img src="assets/hero.png" alt="QR Seal by Korbin: verifiable QR codes that still work in every camera app" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal/actions/workflows/ci.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/korbin-eu/qr-seal/ci.yml?branch=main&style=flat-square&label=tests&labelColor=0A0D12&color=3DD68C"></a>
  <a href="SPEC.md"><img alt="spec: 1.0" src="https://img.shields.io/badge/spec-1.0-FFD34E?style=flat-square&labelColor=0A0D12"></a>
  <a href="LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
  <img alt="post-quantum: ML-DSA-44" src="https://img.shields.io/badge/post--quantum-ML--DSA--44-95A0AF?style=flat-square&labelColor=0A0D12">
  <a href="https://korbin.eu"><img alt="by Korbin" src="https://img.shields.io/badge/by-KORBIN-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
</p>

<p align="center"><b>An open standard by <a href="https://korbin.eu">Korbin</a>, an EU-based software studio.</b><br>
<a href="https://korbin-eu.github.io/qr-seal/"><b>Try it live</b></a> · <a href="SPEC.md">Specification</a> · <a href="#quick-start">Quick start</a> · <a href="#verified-brands">Verified brands</a> · <a href="SECURITY.md">Security</a></p>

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

### A real sealed code

This code points to korbin.eu and is signed with the key published at `qr1._qrseal.korbin.eu`. Scan it with any camera app and it opens normally; scan it with the [live verifier](https://korbin-eu.github.io/qr-seal/) and it checks out against real DNS.

<img src="assets/korbin-real-seal.png" width="220" alt="QR Seal code for korbin.eu, signed by korbin.eu">


## How it works

```
https://voltway.example/p/s2?sn=EU27A0441#~qs1.<selector>.<expiry>.<label>.<signature>
```

1. **Still a normal QR code.** The seal sits in the URL fragment (after `#`). Fragments are never
   sent to servers, so legacy scanners and websites are unaffected.
2. **Key in the issuer's DNS.** The issuer publishes its public key as a DNS TXT record, like
   DKIM for email: `qr1._qrseal.voltway.example "v=QRS1; k=ed25519; p=<key>"`. There is no
   central authority.
3. **Bound to the domain.** Keys are looked up under the URL's own domain, so a seal can't be
   copied onto another link.
4. **Post-quantum ready.** `qs2` batch seals sign up to 65 536 codes at once with ML-DSA-44
   (FIPS 204). Each code carries a short reference, so a post-quantum seal is *shorter* than a
   classical one. Codes can carry both seals.
5. **Accessible.** An optional spoken label ("Parking payment, meter 4411") lets screen readers
   say what a code is before it opens.

Full details: [SPEC.md](SPEC.md) (1.0). Conformance: [test-vectors/qrseal-v1.json](test-vectors/qrseal-v1.json).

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
qrseal keygen example.com --selector pq1 --pq      # post-quantum key
qrseal batch urls.csv --domain example.com --selector pq1 --id launch --dual qr1 -o out/
python -m qrseal.server --port 8878               # demo studio at / and phone scanner at /scan
```

JavaScript (browsers and Node 18+):

```js
import { verify } from 'qrseal';          // npm install qrseal
const r = await verify(scannedText);
if (r.status === 'VERIFIED') show(`✓ ${r.brand}`);
else if (!r.safeToOpen) warn(r.headline);
```

Keys, the local trust store and the demo brand registry live in `~/.qrseal`
(private keys are `chmod 600`). Never put signing keys on a public web server.

## Status

**v1.0**: stable spec, Python and JavaScript reference implementations, 30 shared conformance
vectors, post-quantum `qs2` seals, public verify site. See [CHANGELOG.md](CHANGELOG.md).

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
- `qrseal/static/fonts/` and `site/fonts/`: Space Grotesk, Space Mono and Sora (subset), SIL Open Font License 1.1.
- `js/` depends on [@noble/curves](https://github.com/paulmillr/noble-curves), [@noble/hashes](https://github.com/paulmillr/noble-hashes) and [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum), MIT licence.

---

<p align="center"><sub><b>KORBIN</b> · We build the system your idea runs on. · <a href="https://korbin.eu">korbin.eu</a></sub></p>
