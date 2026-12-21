# Changelog

## 1.0.2 — 2026-12-21

Second round of internal pentesting.

- **Demo server (`qrseal.server`):** fixed a path traversal (`/static//etc/passwd` read any file)
  and a key-name traversal in `/api/make` that could load a signing key from outside the demo
  key folder. Key names are now validated in the key store too. Only the demo server and local
  key store were affected; the verifiers were not.
- DNS key lookup: several `v=QRS1` records under one name now count as revoked instead of
  "whichever DNS returns first", and a DNS error now gives `UNAVAILABLE` without falling back to
  parent domains or `.well-known`, so a blocked DNS can't hide a revocation.
- Expiry and batch index must be written in one canonical form (no leading zeros; at most 8 and 4
  base36 digits), and only the `#` that starts the fragment is dropped before a seal.
- Batch manifests must give `size` as a number (Python treated `true` as 1).
- Spec: `pq=required` is now precisely defined. It belongs on the classical key record and makes
  a `qs1` seal under that key valid only next to a verifying `qs2` seal. The CLI explains this.
- Weak Ed25519 keys are now refused (`NO_KEY`) by both verifiers: wrong length, non-canonical, or
  one of the eight small-order points. A small-order "identity" key made the Python verifier
  (OpenSSL) and JavaScript's default ZIP-215 mode accept a fixed signature on any message. Only a
  domain's own key records could publish such a key, so it could not be used to impersonate
  another domain. JavaScript now also verifies with strict RFC 8032 rules (`zip215: false`).
- Conformance vectors: 41 → 48. DNS tests: 4 → 6 in JavaScript, plus new Python DNS tests.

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
