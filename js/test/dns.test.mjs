// DNS-over-HTTPS and .well-known lookup with a mocked fetch (no network).
import { readFileSync } from 'node:fs';
import { verify, Resolver } from '../src/qrseal.js';
const doc = JSON.parse(readFileSync(new URL('../../test-vectors/qrseal-v1.json', import.meta.url)));
const pq = doc.trust['voltway.example'].pq1.split(':')[1];
const ed = doc.trust['voltway.example'].qr1.split(':')[1];
const chunk = (s) => s.match(/.{1,255}/g).map((x) => `"${x}"`).join(' ');
const dnsAnswers = {
  'qr1._qrseal.voltway.example': `v=QRS1; k=ed25519; p=${ed}`,
  'pq1._qrseal.voltway.example': `v=QRS1; k=ml-dsa-44; p=${pq}`,
};
const fetchImpl = async (url) => {
  const u = new URL(url);
  if (u.hostname === 'cloudflare-dns.com') {
    const name = u.searchParams.get('name');
    const txt = dnsAnswers[name];
    return { ok: true, json: async () => (txt ? { Status: 0, Answer: [{ name, type: 16, data: chunk(txt) }] } : { Status: 3 }) };
  }
  if (u.pathname === '/.well-known/qrseal/batch/vec-2027.json')
    return { ok: true, json: async () => doc.manifests['voltway.example']['vec-2027'] };
  return { ok: false, status: 404, json: async () => ({}) };
};
const resolver = new Resolver({ fetchImpl });
let fails = 0;
for (const c of doc.cases.filter((c) => ['qs1 genuine (subdomain, key on parent)', 'qs2 genuine', 'dual seal qs2+qs1', 'qs1 url altered'].includes(c.name))) {
  const r = await verify(c.input, { resolver, brands: doc.brands, now: doc.now });
  const want = c.expect.status;
  const ok = r.status === want && (want !== 'VERIFIED' || r.keySource === 'dns');
  if (!ok) { fails++; console.log('FAIL', c.name, r.status, r.keySource, want); }
}
console.log(`dns: ${4 - fails}/4 passed`);
if (fails) process.exit(1);
