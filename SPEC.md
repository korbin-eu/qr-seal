# QR Seal — specification 1.3.2

Status: **1.3.2**, published by [Korbin](https://korbin.eu). Licence: MIT.
Conformance: an implementation is conformant when it produces the expected result for every case
in [`test-vectors/qrseal-v1.json`](test-vectors/qrseal-v1.json).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in RFC 2119.

## 1. Goal and design

QR Seal lets a scanner prove who issued a QR code that carries an `https` URL *before* the URL is
opened, without breaking any existing scanner.

1. The proof (a **seal**) sits at the end of the URL fragment. Fragments are never sent to web
   servers, and scanners that don't know QR Seal open the URL as usual.
2. Issuer keys are published under the issuer's own domain (DNS TXT or HTTPS), so there is no
   central authority, and a seal is only valid for URLs on that domain or its subdomains.
3. Two seal formats exist:
   - **`qs2`**: post-quantum (ML-DSA-44, -65 or -87), verified online against a signed batch manifest. This
     is the **default** format: issuers SHOULD seal new codes with `qs2`.
   - **`qs1`**: classical (Ed25519), verifiable offline. Legacy: kept so existing codes keep
     working, and for dual seals next to a `qs2` seal.
   A code MAY carry both. A single code is sealed with `qs2` as a batch of one.

## 2. Sealed URL

```
sealed = base-url "#" [original-fragment] 1*seal
seal   = qs1-seal / qs2-seal
qs1-seal = "~qs1." selector "." expiry "." label "." signature
qs2-seal = "~qs2." selector "." batch "." index "." expiry "." label "." salt
```

| Field | Rule |
|---|---|
| selector, batch | `[a-z0-9-]{1,32}` |
| expiry | Unix seconds in lower-case base36 without leading zeros, at most 8 digits (`0\|[1-9a-z][0-9a-z]{0,7}`); `0` means no expiry |
| index | Position in the batch, lower-case base36 without leading zeros, at most 4 digits |
| label | base64url (RFC 4648 §5, no padding) of a UTF-8 description of at most 64 code points; MAY be empty. MUST NOT contain characters of Unicode category Cc, Cf, Zl or Zp (control, format such as bidi overrides and the byte-order mark, line and paragraph separators). A seal whose label breaks this rule is malformed. |
| signature | base64url of an Ed25519 signature (64 bytes) |
| salt | base64url of 16 random bytes |

### 2.1 Splitting and the base URL

0. Scanners remove ASCII whitespace (space, tab, LF, CR, FF) from both ends of the scanned text,
   and nothing else.
1. The seal part starts at the first match of `~qs[0-9].` that comes after the first `#` in the
   text. A `~qs` sequence before the first `#` is part of the URL, not a seal; text without `#`
   has no seals. Everything before the seal part is the **raw base**. If the raw base ends in the
   `#` that starts its fragment (its only `#`), that `#` is removed. A second `#` is kept.
2. Seals are split at each `~qs[0-9].`. A code MUST NOT carry two seals of the same format.
3. The **canonical base** is the raw base with scheme and host lower-cased. Every other character
   (port, path, query, original fragment) is kept exactly as it stands.
4. Issuers MUST NOT seal URLs that are not `https`, or that contain userinfo (`user@host`).
   Scanners MUST treat text whose raw base contains a character in U+0000–U+0020 or U+007F as
   "not a web address".
5. In a sealed code the authority MUST be a plain host with an optional port: one or more labels
   of `[a-z0-9]` and inner `-`, joined by `.`, at least two labels, no trailing dot, then
   optionally `:` and 1–5 digits (compared case-insensitively). The last label MUST contain a
   letter, so an IP address (`169.254.169.254`, `127.0.0.1`) is never a sealed host: a verifier
   running on a server must not be made to fetch from internal addresses. Internationalised names MUST be
   written in their `xn--` form. A sealed code that breaks this rule is `INVALID`. This keeps the
   host every implementation and every browser sees identical.

### 2.2 qs1 signature

```
message = "QRS1" 0x00 canonical-base 0x00 selector 0x00 expiry 0x00 label-utf8
signature = Ed25519(issuer key, message)
```

### 2.3 qs2 batch seal

The issuer collects up to **65 536** codes into a batch and signs them all at once.

```
leaf-data(i) = "QRS2-LEAF" 0x00 batch 0x00 uint32be(i) 0x00 salt 0x00 canonical-base 0x00 label-utf8 0x00 expiry
leaf(i)      = SHA-256(0x00 || leaf-data(i))
root         = Merkle tree hash over leaf(0..n-1)          (RFC 9162 §2.1.1)
root-message = "QRS2-ROOT" 0x00 batch 0x00 selector 0x00 uint32be(n) 0x00 root 0x00 expiry
root-sig     = ML-DSA.Sign(issuer key, root-message, context = "QRS2")   (FIPS 204; 44, 65 or 87)
```

All codes in a batch share one expiry. The issuer publishes the **batch manifest** at
`https://<key-domain>/.well-known/qrseal/batch/<batch>.json`:

```json
{"v":"QRS2","batch":"launch-2027","selector":"pq1","alg":"ml-dsa-44","size":3,
 "exp":"0","root":"<b64u>","sig":"<b64u>","leaves":["<b64u>", "..."]}
```

The manifest's `alg` MUST equal the `k` of the key record that verifies it; otherwise the code is
`INVALID`. Scanners download the whole manifest, not a per-code proof, so the issuer cannot tell
which code in the batch was scanned.

**Batches and privacy.** A batch of one (the 1.1 default for `qrseal make`) gives each code its
own manifest URL, so every fetch tells the issuer that this exact code was scanned, and from which
IP address. Issuers who don't want to track scans SHOULD seal codes in larger batches. Scanners
SHOULD cache keys and manifests (the reference implementations keep them for one hour) and MAY
fetch them through a privacy proxy.

## 3. Issuer keys

### 3.1 DNS (primary)

```
<selector>._qrseal.<domain>  TXT  "v=QRS1; k=<alg>; p=<base64url public key>[; pq=required]"
```

- `k` is `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` or `ed25519`. A record without `k` is read as
  `ed25519`, so that records published before 1.1 keep working; issuers SHOULD always write `k`
  explicitly. New keys SHOULD be ML-DSA. `ml-dsa-87` is the CNSA 2.0 level; it makes printed
  codes no bigger (the signature lives only in the manifest), only the DNS record (about 3.5 kB
  instead of 1.8 kB). ML-DSA keys (1312, 1952 or 2592 bytes) need a TXT record split into
  255-byte character strings. Scanners MUST concatenate the strings.
- An empty `p=` revokes the selector.
- `pq=required` belongs on a **classical** (`ed25519`) key record. It means: a `qs1` seal made
  with this key is valid only on a code whose `qs2` seal verifies. Scanners that support `qs2`
  MUST treat a code as `INVALID` when its only usable seal is a `qs1` seal under such a key.
  Scanners that only know `qs1` will still accept the classical seal, which is what lets issuers
  use dual seals during the transition. `pq=required` on an ML-DSA record has no effect.
  To stop accepting a classical key altogether, revoke it with an empty `p=`.

### 3.2 HTTPS (fallback)

`https://<host>/.well-known/qrseal.json`:

```json
{"keys": {"qr1": "ed25519:<b64u>", "pq1": "ml-dsa-44:<b64u>"}, "revoked": [], "pq": "required"}
```

In this file, `"pq": "required"` applies to every classical key the file lists.

### 3.3 Lookup order

For a URL host `a.b.example.com`, scanners MUST look for the selector under `a.b.example.com`,
then `b.example.com`, then `example.com`. They MUST NOT look under a bare top-level domain.

1. DNS TXT, from the most specific domain to the least specific. A name with no `v=QRS1`
   record (NXDOMAIN, or no matching TXT) moves on to the next domain.
2. If DNS gives no record at all, the `.well-known` file on the URL host.

The first name that has a `v=QRS1` record decides the result. If that name carries more than
one `v=QRS1` record, or any of them has an empty `p=`, the selector counts as revoked (fail
closed). If a DNS lookup fails (timeout, SERVFAIL, refused, no DoH answer), scanners MUST stop,
MUST NOT fall back to a parent domain or the `.well-known` file, and report `UNAVAILABLE` for
that seal. Otherwise a network that blocks DNS could hide a revocation. Before reporting
`UNAVAILABLE`, a scanner MAY ask the same name again over another transport, such as
DNS-over-HTTPS: some resolvers drop answers as large as an ML-DSA key.

**Transport.** Plain DNS (UDP port 53) can be answered by anyone on the scanner's network, so a
hostile Wi-Fi network could serve its own key. Scanners SHOULD look keys up over an authenticated
transport (DNS-over-HTTPS or DNS-over-TLS to a trusted resolver) or validate DNSSEC. A scanner that
does so MUST NOT fall back to plain DNS when the authenticated lookup fails: it reports
`UNAVAILABLE` instead. The reference implementations use DNS-over-HTTPS by default.

Scanners MUST NOT trust an `ed25519` key that is not 32 bytes, is not canonically encoded
(y ≥ 2^255 − 19), or is one of the eight small-order points: they report `NO_KEY`. Signature checks
MUST follow the strict RFC 8032 rules (cofactorless, canonical S), not ZIP-215. A key MUST be
used only with the seal format its algorithm belongs to (`qs1`: `ed25519`; `qs2`: `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`). For any other combination,
scanners MUST fail closed with `NO_KEY`.

## 4. Verification

Scanners check seals from strongest to weakest: `qs2` first, then `qs1`.

1. Missing or revoked key, or unsupported algorithm → try the next seal. If none is left,
   `NO_KEY`.
2. `qs2` manifest unreachable → try the next seal. If none is left, `UNAVAILABLE`.
3. Any seal that is present but does not verify → `INVALID` immediately. A wrong seal means the
   code was changed.
4. A `qs1` seal under a key marked `pq=required` → `INVALID`. This is downgrade protection.
5. Valid seal past its expiry → `EXPIRED`.
6. Valid seal → `VERIFIED` if the key domain is in a trusted brand registry, else `SIGNED`.
7. A verdict that rests on a `qs1` seal alone carries the warning "Classical seal (Ed25519): ask
   the issuer to move to a post-quantum seal". Scanners SHOULD show it.

| Status | Scanner shows |
|---|---|
| VERIFIED | Green, the verified brand name |
| SIGNED | Amber, the key domain in prominent text |
| UNSEALED | Neutral: ordinary QR code |
| UNAVAILABLE | Neutral: could not check right now |
| INVALID, NO_KEY, EXPIRED | Red |
| NOT_A_URL | Neutral |

- Scanners MUST NOT open a red verdict automatically.
- Scanners SHOULD warn about punycode (`xn--`) labels and non-ASCII hosts, plain `http`,
  userinfo, and `\` or `%` in the host part of a URL.
- Scanners SHOULD offer to read the verdict and label aloud.

## 5. Brand registry

A brand registry maps key domains to verified legal names (and later logos). Domain verification
is free by design. Brand verification is a service that registry operators MAY charge for.
Scanners MAY trust several registries.

A registry file (`QRB1`) is:

```json
{"v":"QRB1","key":"korbin-2026","alg":"ml-dsa-87","payload":"<JSON text>","sig":"<b64u>"}
```

- `payload` is JSON text: `{"issued": unix, "expires": unix, "brands": {domain: {"name": str}},
  "log": {"size": n, "head": hex}}`. `issued` and `expires` are whole numbers of seconds; `log`
  is optional and points at the public log the brands were built from (below).
- `sig` is ML-DSA (FIPS 204, context `"QRB1"`) over the UTF-8 bytes of `payload` exactly as
  written, so no JSON canonicalisation is needed.
- Scanners MUST pin the registry public keys (by `key` id) in their code or configuration, not
  fetch them next to the file. They MUST reject a registry that is signed by an unknown key,
  doesn't verify, is expired, has an `issued` time more than 5 minutes in the future, or is valid
  for more than **45 days** (`expires − issued`). The short life means a removed brand
  disappears from every scanner within weeks, even from cached or replayed copies. The Korbin
  registry is signed for 30 days and re-signed weekly.
- Operators SHOULD pin a second, backup key kept on a different machine, so losing the signing
  machine never means losing the registry. Korbin pins `korbin-2026` and `korbin-2026-b`.
- A rejected or missing registry means **no brands**: every valid code shows as `SIGNED`, never
  green. The Korbin registry key is ML-DSA-87 and lives only on Korbin's signing machine.

### 5.1 Public log

Every change SHOULD be appended to a public, append-only log. Korbin's is
[`registry/log.jsonl`](registry/log.jsonl): one JSON object per line, never edited:

```json
{"seq":3,"time":1798761600,"action":"add","domain":"example.eu","name":"Example","entity":"BE0123456789","evidence":"<sha256>","prev":"<sha256 of line 2>"}
```

- `action` is `add`, `rename` or `remove`; `add` and `rename` carry `name` (same rules as labels:
  at most 64 characters, no control, bidi or line-separator characters). `remove` MAY carry `reason`.
- `entity` is the company id the check was done against (EU VAT number, or `LEI:` + LEI).
  `evidence` is the SHA-256 of the reviewer's dossier, which Korbin keeps.
- `prev` is the SHA-256 of the previous line's bytes (64 zeros for the first). `seq` counts from
  1 and `time` never goes backwards. Replaying the log gives the brand list.
- The signed registry's `log` names the log's `size` and `head` (SHA-256 of the last line). An
  auditor checks that the registry's brands equal the replayed log and that the pointer matches:
  `qrseal registry audit registry/log.jsonl site/brands.json`. CI runs this on every push.

### 5.2 Brand verification

How Korbin decides what enters the log (informative):

1. The domain already publishes a QR Seal key (proves control of the domain).
2. Automated checks on free official sources (`tools/brandcheck.py`): EU VAT register (VIES),
   GLEIF, the national register (KBO for Belgium), the company named on its own website,
   EU and national trade marks (EUIPO TMview), look-alikes of listed brands, DNSSEC and domain age.
   A brand name that differs from the legal name must be a trade mark the company owns, or a trade
   name in the national register that nobody else holds as a live mark. A trade name alone is not
   proof: companies pick their own.
3. Proof of authority: a legal representative named in the register signs the request with a
   qualified eID (itsme, Belgian eID), or enters a code posted to the registered office address
   taken from the register, never an address the requester gives.
4. A person reviews the dossier and decides. Listed companies are re-checked daily
   (`brandcheck.py --recheck`); a dissolved company or a revoked key leads to removal.

Requests: [korbin.eu/verify](https://korbin.eu/verify/).

## 6. Security considerations

- **Trust anchor.** The issuer's DNS is the trust anchor. Issuers SHOULD use DNSSEC, a registrar
  lock and hardware-key 2FA.
- **Signing keys.** Keys SHOULD live in hardware or a KMS, never on a web server. Use short
  expiries and rotate selectors.
- **Look-alike domains.** A seal proves who controls a domain, not who a company is. A scammer
  can seal their own look-alike domain. That is why `SIGNED` is amber and why the brand
  registry exists.
- **Copied codes.** A copy of a genuine code leads only to the genuine URL. Single-use tickets
  still need server-side checks.
- **Classical curves.** In December 2026 US agencies advised moving away from 256-bit elliptic
  curves, which include the curve behind Ed25519, as soon as possible, citing new cryptanalysis.
  Quantum computers would break them too. That is why `qs2` (ML-DSA) is the default since 1.1, why `ml-dsa-87` (the level
  the NSA's CNSA 2.0 targets) is supported since 1.2, and why scanners flag classical-only codes.
  Issuers SHOULD NOT issue new `qs1`-only codes, SHOULD give existing classical keys
  `pq=required` once their codes carry `qs2`, and SHOULD revoke classical keys they no longer need.
- **Parser differences.** Browsers follow the WHATWG URL standard, which differs from older URL
  parsers (for example `\` is a path separator for `https`). Rules 2.1.0, 2.1.1 and 2.1.5 exist so
  that a code cannot verify as one site and open another. Implementations SHOULD run the
  differential fuzzer in `tools/fuzz_gen.py` against the reference verifier.
- **Privacy.** Scanners fetch keys and manifests from the issuer domain. DNS-over-HTTPS,
  caching and whole-batch manifests limit what the issuer learns; a batch of one reveals each scan
  (see 2.3).
- **Clocks.** Expiry is checked against the scanner's clock. A device with its clock set back
  accepts expired codes. Scanners SHOULD use network time.

## 7. Versioning

New seal formats use a new digit (`~qs3.`). Scanners MUST skip seals in formats they don't know
when the code also carries a seal they do know. A code that carries only unknown formats is
`INVALID`, so it fails closed.
