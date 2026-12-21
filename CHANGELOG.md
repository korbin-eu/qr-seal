# Changelog

## 1.0.1 — 2026-12-21

Security hardening from an internal adversarial review. No change to the seal formats: every code
sealed with 1.0 that a correct issuer could produce still verifies.

- Seals are only recognised after the first `#`. Before, `https://site/~qs1.…` (no `#`) verified,
  although a browser opens a different path.
- Sealed codes must use a plain ASCII host (`xn--` form for internationalised names). Unicode,
  `\` and `%` in the host now make a sealed code `INVALID`, and unsealed codes with them get a
  warning.
- Labels are limited to 64 characters and may not contain control, bidi-override, byte-order-mark
  or line-separator characters, so a label cannot visually spoof the verdict.
- Only ASCII whitespace is trimmed from scanned text, identically in Python and JavaScript.
- Read-aloud is now opt-in, uses the device's best natural voice and calm plain sentences.
- New: differential fuzzer (`tools/fuzz_gen.py` + `js/test/fuzz.mjs`) runs 20,000 mutated codes
  through both verifiers on every push; they must agree, and no passing code may open another site.
- Conformance vectors: 30 → 41 cases.

## 1.0.0 — 2026-12-21

First stable release of the QR Seal standard and reference implementations.

- **Specification 1.0** ([SPEC.md](SPEC.md)): normative rules, key lookup order, verdicts,
  security considerations and versioning.
- **qs2 post-quantum batch seals**: up to 65 536 codes per batch, Merkle tree (RFC 9162, SHA-256)
  signed once with ML-DSA-44 (FIPS 204). The seal is shorter than a classical one.
- **Dual seals**: `qs2` and `qs1` on one code. `qs2` is checked online, with an offline fallback
  to `qs1`.
- **Downgrade protection**: `pq=required` in a domain's key record blocks classical-only seals.
- **Forward compatibility**: unknown future seal formats are skipped. A code with only unknown
  formats fails closed.
- **Conformance vectors** ([test-vectors/qrseal-v1.json](test-vectors/qrseal-v1.json)): 30 cases.
  The Python and JavaScript implementations both pass all of them.
- **JavaScript verifier** (`js/`, npm package `qrseal`): browsers and Node 18+, DNS-over-HTTPS key
  lookup, audited noble cryptography.
- **Python**: `qrseal batch` command, ML-DSA-44 keys, `--dual` seals.
- **Public verify site** on GitHub Pages: camera scanner, paste and photo checks, live demo
  codes, all client-side.

## 0.2.0 — 2026-12-21

Korbin branding, algorithm-agile key records, `pq=required` flag, repository docs and CI.

## 0.1.0 — 2026-12-20

Prototype: qs1 seals, DNS and `.well-known` key lookup, CLI, demo studio and phone scanner.
