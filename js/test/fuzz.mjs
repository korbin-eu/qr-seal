import { readFileSync } from 'node:fs';
import { verify, Resolver } from '../src/qrseal.js';
const d = JSON.parse(readFileSync(new URL('../../test-vectors/qrseal-v1.json', import.meta.url)));
const cases = JSON.parse(readFileSync(process.argv[2]));
const resolver = new Resolver({ local: d.trust, manifests: d.manifests, useNetwork: false });
let diff = 0, danger = 0;
for (const c of cases) {
  const r = await verify(c.input, { resolver, brands: d.brands, now: d.now });
  if (r.status !== c.status || r.signer !== c.signer) { diff++; if (diff <= 8) console.log('DIFF', JSON.stringify(c.input), 'py', c.status, 'js', r.status); }
  // danger: a passing code whose browser destination host is not the signer's domain (or a subdomain of it)
  if (r.status === 'VERIFIED' || r.status === 'SIGNED') {
    let h; try { h = new URL(c.input).hostname; } catch { h = '(unparseable)'; }
    if (!(h === r.signer || h.endsWith('.' + r.signer))) { danger++; console.log('DANGER', JSON.stringify(c.input), r.status, 'signer', r.signer, 'browser opens', h); }
  }
}
console.log(`fuzz: ${cases.length} cases, ${diff} disagreements, ${danger} passing codes that open elsewhere`);
process.exit(diff || danger ? 1 : 0);
