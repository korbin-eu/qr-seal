# qrseal (JavaScript)

Verify [QR Seal](https://github.com/korbin-eu/qr-seal) codes in browsers and Node 18+.
QR Seal is an open standard by [Korbin](https://korbin.eu): verifiable QR codes that still work in every camera app.

Not on npm yet (the name `qrseal` there is not ours until this line says so). Install the release file:

```bash
npm install https://github.com/korbin-eu/qr-seal/releases/download/v1.3.2/qrseal-1.3.2.tgz
```

```js
import { verify } from 'qrseal';

const r = await verify(scannedText);
if (r.status === 'VERIFIED') console.log(`✓ ${r.brand}: ${r.label}`);
else if (!r.safeToOpen) console.warn(r.headline);
```

- **Seal formats:** classical `qs1` (Ed25519, offline) and post-quantum `qs2` (ML-DSA-44, -65 or -87 batch seals).
- **Key lookup:** DNS-over-HTTPS by default (Cloudflare). Use `new Resolver({ doh })` to choose another resolver.
- **Conformance:** passes every case in `test-vectors/qrseal-v1.json`, the same vectors as the Python reference.
- **Dependencies:** only audited [@noble](https://paulmillr.com/noble/) cryptography.

Browser bundle: `dist/qrseal.min.js` exposes `window.QRSeal`.

MIT © 2026 Korbin
