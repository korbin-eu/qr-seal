# Changelog

## 1.3.3 (unreleased)

- **iPhone App Clip prototype** in `ios/`: same verifier as the website, tested in the simulator, not in the App Store.
- JavaScript: noble curves and hashes 2.5, noble post-quantum 0.8, esbuild 0.28. Same answers on every vector and in the
  fuzz test. The npm package now needs Node 20.19 or later.
- Brand check: the trademark search also tries the brand as one word, as separate words and with hyphens.
- Brand check: the live EUIPO trademark search logs in on another address than the sandbox does; the tool now uses it.

## 1.3.2 — 2026-12-22

Brand checks and documentation. The seal format, verifiers and registry are unchanged.

- **Trade mark search.** `tools/brandcheck.py --euipo FILE` searches EU and national trade marks through
  EUIPO's TMview API: does this company own the brand, or does somebody else?
- **A trade name is no longer proof on its own.** Companies pick their KBO trade names themselves, so a
  matching trade name is green only when the trade mark search finds no other owner.
- Trade names registered on a Belgian establishment unit are read too.
- **On PyPI and npm.** `pip install qrseal` and `npm install qrseal`. The README named these packages
  before they were published; the names were unclaimed throughout and now belong to `korbin-eu`.

## 1.3.1 — 2026-12-22

From GitHub code scanning (CodeQL), triaged by hand.

- **No sealed codes on IP-address hosts.** A sealed code for `https://169.254.169.254/…` (a cloud
  metadata address) or `https://127.0.0.1/…` passed the host rule, so a verifier running on a server
  would fetch `/.well-known/qrseal.json` from that internal address. A host's last label must now
  contain a letter; such codes are `INVALID` before any lookup. Server-side verifiers should still
  block outgoing requests to private networks.
- **Linear-time whitespace trim in JavaScript.** The trimming regex could take quadratic time on a
  long run of spaces inside scanned text; it is now a plain loop.
- Conformance vectors 57 → 60.

## 1.3.0 — 2026-12-22

Brand registry hardening and brand verification.

- **Short-lived registry.** Scanners now reject a brand registry valid for more than 45 days;
  Korbin signs for 30 days and re-signs weekly. A removed brand drops out of every scanner within
  weeks, even from cached or replayed copies. Dates must be whole numbers.
- **Backup registry key.** A second ML-DSA-87 key, `korbin-2026-b`, is pinned in both verifiers
  and kept on a different machine from the signing key.
- **Public append-only brand log.** `registry/log.jsonl` records every addition, rename and
  removal, hash-chained line by line. The signed registry names the log's size and head, and CI
  (`registry-audit`) checks on every push that the two match. New: `qrseal registry log` and
  `qrseal registry audit`.
- **Brand check tool.** `tools/brandcheck.py` gathers VIES, GLEIF, KBO, the company's own site,
  look-alike, DNSSEC and domain-age checks into a dossier for the reviewer, and re-checks listed
  brands daily (`--recheck`).
- **Brand verification requests** at [korbin.eu/verify](https://korbin.eu/verify/).
- Spec 1.3.0: registry validity limit, backup keys, log format (§5.1), how brands are checked
  (§5.2). Registry vectors 7 → 15; new log tests.

## 1.2.0 — 2026-12-21

Third security round, after the December 2026 NSA advisory on 256-bit elliptic curves.

- **Keys are looked up over DNS-over-HTTPS by default (Python).** Plain DNS can be answered by
  anyone on the scanner's network, so a hostile Wi-Fi network could have served its own key and
  made a forged code verify. There is no fallback from DoH to plain DNS. `--system-dns` opts in to
  the system resolver for trusted networks. (Browsers and the JavaScript verifier already used DoH.)
- **ML-DSA-65 and ML-DSA-87.** `qs2` now accepts all three FIPS 204 parameter sets; ML-DSA-87 is
  the level the NSA's CNSA 2.0 targets. Printed codes are the same size at every level (the
  signature lives only in the batch file). `qrseal keygen --level 87`. A batch file whose `alg`
  differs from the key record's `k` is rejected.
- **Classical-seal warning.** A code that passes on an Ed25519 (`qs1`) seal alone now carries the
  warning "Classical seal (Ed25519): ask the issuer to move to a post-quantum seal".
- **Signed brand registry (`QRB1`).** The list behind green verdicts is now signed with an
  ML-DSA-87 key that stays on Korbin's signing machine; both verifiers pin its public key. A
  missing, edited, re-signed or expired registry means no green verdicts. New:
  `qrseal registry sign|check`, `verifyRegistry()` in JavaScript, `test-vectors/registry-v1.json`.
- **Less scan tracking.** Both verifiers cache keys and batch files for an hour. The spec now says
  plainly that a batch of one reveals each scan to the issuer and recommends larger batches.
- **4 MB limit on batch files in JavaScript**, the same as Python.
- **Supply chain.** GitHub Actions are pinned to commit SHAs, workflows have least-privilege
  permissions, and Dependabot watches Actions, npm and pip. CodeQL code scanning is on, and `main`
  can no longer be force-pushed or deleted.
- Spec 1.2.0: transport rule (authenticated DNS, no plain-DNS fallback), batch privacy, ML-DSA
  levels, registry format, clock note. Conformance vectors 53 → 57; registry vectors 7; DNS tests 8.

## 1.1.2 — 2026-12-21

- The Python verifier now retries a failed DNS lookup over DNS-over-HTTPS before reporting
  `UNAVAILABLE`. Some resolvers (Tailscale's MagicDNS, for example) drop answers as large as an
  ML-DSA-44 key, about 1.8 kB, so post-quantum keys could not be found from such networks. The retry
  asks the same name only: there is still no fallback to parent domains or `.well-known`.
- The real sample code in the README is now post-quantum (`qs2` with korbin.eu's ML-DSA-44 key,
  batch file published at korbin.eu).

## 1.1.1 — 2026-12-21

- **Fixed: batch ids for single codes could collide.** 1.1.0 built them from the time plus 16
  random bits, so two codes sealed in the same second clashed about once in 65,000 (34 times in
  a test of 2,000). A clash overwrites the first code's published batch file, and that code
  stops verifying. Ids are now 80 random bits with no timestamp, which also stops them from
  revealing when a code was made. `qrseal make` refuses to overwrite an existing batch file.
- Conformance vectors: 48 → 53, covering the 1.1 default (one code, one `qs2` seal): a swapped
  batch, a swapped URL, a wrong index and a code moved to another site.

## 1.1.0 — 2026-12-21

Post-quantum by default. No change to the seal formats: every code sealed with 1.0 still verifies.

- **New keys are ML-DSA-44.** `qrseal keygen example.com` now makes a post-quantum key under
  selector `pq1`. A classical Ed25519 key needs `--classical` and is meant for dual seals only.
- **`qrseal make` gives a `qs2` seal** with an ML-DSA-44 key (the new default selector `pq1`), as a
  batch of one, and writes the batch file to publish at `/.well-known/qrseal/batch/`. With an
  Ed25519 key it still makes a `qs1` seal, with a note to move to a post-quantum key.
- The demo studio lists post-quantum keys first and seals with them as `qs2`.
- `qrseal revoke` now needs `--selector`, so it never revokes a default key by accident.
- Spec 1.1.0: `qs2` is the default format and `qs1` is legacy. A DNS record without `k` is still
  read as `ed25519` for compatibility, but issuers should write `k` explicitly. The security
  section now cites the December 2026 advice to move off 256-bit elliptic curves.
- New tests for the defaults (`tests/test_defaults.py`).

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
