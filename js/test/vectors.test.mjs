// Run the shared conformance vectors against the JavaScript implementation.
import { readFileSync } from 'node:fs';
import { verify, Resolver } from '../src/qrseal.js';

const doc = JSON.parse(readFileSync(new URL('../../test-vectors/qrseal-v1.json', import.meta.url)));
const resolver = new Resolver({ local: doc.trust, manifests: doc.manifests, useNetwork: false });
let fails = 0;
for (const c of doc.cases) {
  const r = await verify(c.input, { resolver, brands: doc.brands, now: doc.now });
  const got = { status: r.status, seal: r.seal, signer: r.signer, label: r.label, brand: r.brand, url: r.url, warnings: r.warnings.length };
  const ok = Object.keys(c.expect).every((k) => got[k] === c.expect[k]);
  if (!ok) { fails++; console.log('FAIL', c.name, got, c.expect); }
}
console.log(`vectors: ${doc.cases.length - fails}/${doc.cases.length} passed`);
if (fails) process.exit(1);
