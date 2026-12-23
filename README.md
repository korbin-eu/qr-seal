<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal"><img src="https://raw.githubusercontent.com/korbin-eu/qr-seal/main/assets/hero.png" alt="QR Seal by Korbin: verifiable QR codes that still work in every camera app" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/korbin-eu/qr-seal/actions/workflows/ci.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/korbin-eu/qr-seal/ci.yml?branch=main&style=flat-square&label=tests&labelColor=0A0D12&color=3DD68C"></a>
  <a href="https://github.com/korbin-eu/qr-seal/blob/main/SPEC.md"><img alt="spec: 1.3" src="https://img.shields.io/badge/spec-1.3-FFD34E?style=flat-square&labelColor=0A0D12"></a>
  <a href="https://github.com/korbin-eu/qr-seal/blob/main/LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
  <img alt="post-quantum: ML-DSA" src="https://img.shields.io/badge/post--quantum-ML--DSA-95A0AF?style=flat-square&labelColor=0A0D12">
  <a href="https://korbin.eu"><img alt="by Korbin" src="https://img.shields.io/badge/by-KORBIN-EDF1F6?style=flat-square&labelColor=0A0D12"></a>
</p>

<p align="center"><b>An open standard by <a href="https://korbin.eu">Korbin</a>, an EU-based software studio.</b><br>
<a href="https://korbin-eu.github.io/qr-seal/"><b>Try it live</b></a> · <a href="https://github.com/korbin-eu/qr-seal/blob/main/SPEC.md">Specification</a> · <a href="#quick-start">Quick start</a> · <a href="#verified-brands">Verified brands</a> · <a href="https://github.com/korbin-eu/qr-seal/blob/main/SECURITY.md">Security</a></p>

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

This code points to korbin.eu and carries a post-quantum `qs2` seal. The ML-DSA-44 key is
published at `pq1._qrseal.korbin.eu`, and the signed batch file at
[korbin.eu/.well-known/qrseal/batch/c-5ebc39bdde54658c07a7.json](https://korbin.eu/.well-known/qrseal/batch/c-5ebc39bdde54658c07a7.json).
Scan it with any camera app and it opens normally; scan it with the
[live verifier](https://korbin-eu.github.io/qr-seal/) and it checks out against real DNS.

<img src="https://raw.githubusercontent.com/korbin-eu/qr-seal/main/assets/korbin-real-seal.png" width="220" alt="QR Seal code for korbin.eu with a post-quantum seal, signed by korbin.eu">


## How it works

```
https://voltway.example/p/s2?sn=EU27A0441#~qs2.<selector>.<batch>.<index>.<expiry>.<label>.<salt>
```

1. **Still a normal QR code.** The seal sits in the URL fragment (after `#`). Fragments are never
   sent to servers, so legacy scanners and websites are unaffected.
2. **Key in the issuer's DNS.** The issuer publishes its public key as a DNS TXT record, like
   DKIM for email: `pq1._qrseal.voltway.example "v=QRS1; k=ml-dsa-44; p=<key>"`. There is no
   central authority.
3. **Bound to the domain.** Keys are looked up under the URL's own domain, so a seal can't be
   copied onto another link.
4. **Post-quantum by default.** `qs2` seals use ML-DSA-44 (FIPS 204), and one signature covers up
   to 65 536 codes. Each code carries a short reference, so a post-quantum seal is *shorter* than
   a classical one. The classical Ed25519 format (`qs1`) remains for existing codes and dual seals.
5. **Accessible.** An optional spoken label ("Parking payment, meter 4411") lets screen readers
   say what a code is before it opens.

Full details: [SPEC.md](https://github.com/korbin-eu/qr-seal/blob/main/SPEC.md) (1.3). Conformance: [test-vectors/qrseal-v1.json](https://github.com/korbin-eu/qr-seal/blob/main/test-vectors/qrseal-v1.json).

## Demo

<p align="center">
  <img src="https://raw.githubusercontent.com/korbin-eu/qr-seal/main/assets/studio.png" alt="QR Seal studio: six demo codes and their verdicts" width="68%">&nbsp;&nbsp;
  <img src="https://raw.githubusercontent.com/korbin-eu/qr-seal/main/assets/scanner.png" alt="QR Seal phone scanner showing a verified code" width="24%">
</p>

The studio makes sealed codes and shows how six kinds of code are judged. The phone scanner
reads a code, shows the verdict and reads it aloud. Demo brands use the reserved `.example` domain.

### iPhone App Clip (prototype)

<p align="center">
  <img src="https://raw.githubusercontent.com/korbin-eu/qr-seal/main/assets/iphone-prototype.png" alt="Three iPhone screens. Green: Verified, this code really comes from Korbin. Red: Do not open this code, it was changed after it was made. Orange: Scan it once more, the link arrived without its seal." width="78%">
</p>

Phone cameras do not show who signed a code. An App Clip gets close on iPhone: scan with the normal Camera, tap the card,
and see who made the code before it opens, with nothing to install. [`ios/`](ios) is a first version. It runs the
same verifier as the website and passes the same test vectors.

**What it is not yet:** this has only run in the iPhone simulator, where iOS opens the link and the seal arrives intact. It is
not in the App Store, and the step from the real Camera through the App Clip card has not been tested on an iPhone. The open
question is whether that route also passes on the part of the link after `#`, where the seal sits. If you know, please
[open an issue](https://github.com/korbin-eu/qr-seal/issues).

## Quick start

```bash
pip install qrseal
qrseal keygen example.com                         # ML-DSA-44 key; prints the DNS record to publish
qrseal keygen example.com --level 87              # or ML-DSA-87, the CNSA 2.0 level (same code size)
qrseal make https://example.com/pay --domain example.com \
       --label "Parking payment" --days 365 -o code.png   # also writes the batch file to publish
qrseal verify code.png                            # or a pasted link
qrseal batch urls.csv --domain example.com --id launch -o out/   # many codes, one signature
qrseal keygen example.com --classical             # legacy Ed25519 key, for dual seals only
python -m qrseal.server --port 8878               # demo studio at / and phone scanner at /scan
```

JavaScript (browsers and Node 20.19+):

```js
// npm install qrseal
import { verify } from 'qrseal';
const r = await verify(scannedText);
if (r.status === 'VERIFIED') show(`✓ ${r.brand}`);
else if (!r.safeToOpen) warn(r.headline);
```

The official packages are `qrseal` on [PyPI](https://pypi.org/project/qrseal/) and
[npm](https://www.npmjs.com/package/qrseal), both published by `korbin-eu`.

Keys, the local trust store and the demo brand registry live in `~/.qrseal`
(private keys are `chmod 600`). Never put signing keys on a public web server.

## Status

**v1.3.2** (22 December 2026). The spec is stable, with reference implementations in Python and
JavaScript.

- **Seals:** post-quantum `qs2` by default (ML-DSA-44, -65 or -87); classical `qs1` still verifies.
- **Keys:** looked up over DNS-over-HTTPS, with no fallback to plain DNS.
- **Brands:** a registry signed with ML-DSA-87, valid for 30 days, with a backup key and a public log.
- **Brand checks:** company registers, trade marks and look-alikes, plus a daily re-check.
- **Tests:** 60 shared conformance vectors, 15 registry vectors, 19 brand-rule tests and a
  differential fuzzer, all run on every push.

It has had several rounds of our own security testing and CodeQL scanning, but no independent audit
yet. See [CHANGELOG.md](https://github.com/korbin-eu/qr-seal/blob/main/CHANGELOG.md).

## FAQ

**My camera app already shows the domain. Why do I need this?**
A domain alone doesn't tell you much: `voltway-support.com`, a URL shortener and a redirect all
look plausible on a parking meter. A seal tells you who signed the code. It also works in the
other direction: once people expect a seal on a meter or an invoice, a code without one stands out.

**What if someone copies a genuine code?**
A copy leads to the same genuine address, so there's nothing to gain. Single-use things like
tickets still need a check on the server.

**What if a scammer seals their own look-alike domain?**
They can, and the scanner will say "Signed by voltway-support.com (brand not verified)" in amber
instead of a green brand name. A seal proves who controls a domain. The brand registry is what
ties a domain to a company.

**Why put the seal in the `#fragment`?**
Browsers never send the fragment to the server, and every camera app opens the URL as normal.
Nothing breaks for people or websites that have never heard of QR Seal.

**Why DNS for the keys, and not certificates or an app store?**
Every organisation already controls its DNS, and DNS is how email proves who a sender is (DKIM).
No certificate authority, no account and no fee are needed to start signing.

**Does it work offline?**
The scanner needs to look up the issuer's key once (DNS or HTTPS). Keys can be cached, so a
scanner that has seen a domain before can check classical `qs1` seals offline. Post-quantum
`qs2` seals (the default) need the issuer's batch file, which scanners can also cache.

**Isn't Ed25519 on its way out?**
Yes, which is why new codes use `qs2` seals by default: ML-DSA-44 (FIPS 204) signs a Merkle tree
over a whole batch of codes, and a `qs2` seal is even shorter than a classical one. Classical
`qs1` seals still verify for existing codes. Issuers that still have a classical key can set
`pq=required` on its record to block downgrades.

**What does the issuer learn about who scans?**
Only that someone fetched their key or batch file, the same as visiting their website. The live
verifier uses DNS-over-HTTPS, and a batch file covers thousands of codes.

**How is this different from signed QR codes like the EU COVID certificate?**
Those put signed data inside the code, so they need a special app to read them. A QR Seal code
is still an ordinary web link that every phone can open, with the proof added on.

**How does Korbin make money?**
Domain verification is free, forever. [Brand verification](https://korbin.eu/verify/) (the green
name) is a small paid service, €99 a year, because checking that a domain belongs to a real company
takes human work.

**Can I try to break it?**
Please do. Try to make the [live verifier](https://korbin-eu.github.io/qr-seal/) say
"Verified: Korbin" for a link we didn't sign, and report what you find privately through
[GitHub security advisories](https://github.com/korbin-eu/qr-seal/security/advisories/new).

## Verified brands

Domain verification is free and always will be: publishing the DNS key is the proof.
Brand verification (the green "Verified: <brand>" badge) is a small paid service run by Korbin:
official EU registers, trade marks, a legal representative's signature and a person's review, then a
daily re-check. Registering a trade name isn't enough to get a green badge: if somebody else holds
the mark, we ask for proof. €99 a year; the first 25 brands get their first year free.
Request it at [korbin.eu/verify](https://korbin.eu/verify/).

The brands live in a **signed registry**, [`site/brands.json`](https://github.com/korbin-eu/qr-seal/blob/main/site/brands.json), signed with an
ML-DSA-87 key that never leaves Korbin's signing machine. Both verifiers have its public key built
in, so a registry that is missing, edited, re-signed by anyone else or expired gives no green
verdicts at all. A backup key, kept on a second machine, is pinned too. The registry is valid
for 30 days and re-signed weekly, so a removed brand drops out of every scanner within weeks.

Every addition and removal is in the public, append-only [brand log](https://github.com/korbin-eu/qr-seal/blob/main/registry/log.jsonl), and CI
checks on every push that the signed registry is exactly what the log says. Check it yourself:

    qrseal registry check site/brands.json
    qrseal registry audit registry/log.jsonl site/brands.json

## Security

Please report vulnerabilities privately; see [SECURITY.md](https://github.com/korbin-eu/qr-seal/blob/main/SECURITY.md).

## Licence and trademarks

Code and spec: [MIT](https://github.com/korbin-eu/qr-seal/blob/main/LICENSE) © 2026 Korbin. The Korbin name, wordmark and Corvus mark are
Korbin's brand assets and are not covered by the MIT licence.
"QR Code" is a registered trademark of DENSO WAVE INCORPORATED. QR Seal is not
affiliated with or endorsed by DENSO WAVE.

## Third-party code

- `qrseal/static/jsQR.js`: [jsQR](https://github.com/cozmo/jsQR) 1.4.0, Apache License 2.0.
- `qrseal/static/fonts/` and `site/fonts/`: Space Grotesk, Space Mono and Sora (subset), SIL Open Font License 1.1.
- `js/` depends on [@noble/curves](https://github.com/paulmillr/noble-curves), [@noble/hashes](https://github.com/paulmillr/noble-hashes) and [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum), MIT licence.

---

<p align="center"><sub><b>KORBIN</b> · We build the system your idea runs on. · <a href="https://korbin.eu">korbin.eu</a></sub></p>
