# QR Seal — specification, draft v0.2

Status: **draft**, published by [Korbin](https://korbin.eu). Breaking changes are possible before v1.0.

## 1. Goal

Let a scanner prove who issued a QR code that carries an `https` URL, *before* the URL is
opened, without breaking any existing scanner.

## 2. Sealed URL (format `qs1`)

```
<base-url>#[original-fragment]~qs1.<selector>.<expiry>.<label>.<signature>
```

| Field | Rule |
|---|---|
| `~qs1.` | Marker and format version |
| selector | `[a-z0-9-]{1,32}`; names the issuer key |
| expiry | Unix seconds in base36, or `0` for none |
| label | base64url (no padding) of a UTF-8 description; may be empty |
| signature | base64url (no padding) of an Ed25519 signature (64 bytes) |

- Only `https://` URLs may be sealed. URLs with userinfo (`user@host`) must be refused.
- `base-url` is the scanned text with the seal removed, and a `#` left empty removed too.
  Scheme and host are lower-cased; every other character is signed exactly as it stands.
- Signed message: `"QRS1" 0x00 base-url 0x00 selector 0x00 expiry 0x00 label`.

## 3. Issuer keys

Primary: DNS TXT at `<selector>._qrseal.<domain>`:

```
v=QRS1; k=ed25519; p=<base64url public key>[; pq=required]
```

Fallback: `https://<host>/.well-known/qrseal.json`:

```json
{"keys": {"qr1": "ed25519:<base64url key>"}, "revoked": [], "pq": "required"}
```

- **Search order:** the URL's host, then each parent domain (never a bare top-level
  domain), then the `.well-known` file on the host.
- **Revocation:** an empty `p=` (or the selector listed in `revoked`) means the key is
  revoked.
- **Algorithm agility:** `k` names the algorithm. A `qs1` seal is valid only with
  `k=ed25519`. A scanner must fail closed on any algorithm it doesn't know.
- **Downgrade protection:** `pq=required` means the domain accepts only post-quantum
  seals. Scanners must then reject `qs1` seals for that domain.

## 4. Verification result

| Status | Condition | Scanner shows |
|---|---|---|
| VERIFIED | Valid signature and the key domain is in a trusted brand registry | Green, brand name |
| SIGNED | Valid signature, domain not in a registry | Amber, the domain, prominently |
| UNSEALED | No seal | Neutral |
| INVALID | Signature mismatch, malformed seal, or `pq=required` violated | Red |
| NO_KEY | Key not found, revoked or unsupported algorithm | Red |
| EXPIRED | Valid signature, past expiry | Red |

Scanners should also warn about punycode (look-alike) hosts, plain `http`, and userinfo in
URLs. They must never open a red verdict automatically.

## 5. Brand registry

A brand registry maps domains to verified legal names (and later logos). It is published
as a signed file. Every change is appended to a public, append-only log, so anyone can
audit issued badges. Scanners may trust more than one registry.

## 6. Roadmap

- **v0.3:** JavaScript verifier; public verify page; signed registry format.
- **`qs2`, post-quantum batch seals:**
  - The issuer builds a Merkle tree over a batch of codes and signs the root once with
    ML-DSA (FIPS 204).
  - A code carries `batch-id.index`; the scanner fetches the signed root and the proof
    from the issuer's domain.
  - Security then rests on hash functions.
  - During migration, codes carry both a `qs1` and a `qs2` seal.
- **Inline post-quantum** (FN-DSA, about 666 bytes) for large printed codes once FIPS 206
  is final.

## 7. Security notes

- Keep signing keys in a hardware key or a cloud KMS, never on a web server.
- Use short expiry dates and rotate selectors.
- Protect the issuer domain with DNSSEC, a registrar lock and hardware-key 2FA: DNS is the
  trust anchor.
