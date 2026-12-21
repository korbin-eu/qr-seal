import { readFileSync } from 'node:fs';
import { verifyRegistry } from '../src/qrseal.js';
const d = JSON.parse(readFileSync(new URL('../../test-vectors/registry-v1.json', import.meta.url)));
let fails = 0;
for (const c of d.cases) {
  let got;
  try { got = Object.keys(verifyRegistry(c.doc, { now: d.now, keys: d.keys })).sort(); } catch { got = null; }
  if (JSON.stringify(got) !== JSON.stringify(c.brands)) { fails++; console.log('FAIL', c.name, got, c.brands); }
}
console.log(`registry: ${d.cases.length - fails}/${d.cases.length} passed`);
process.exit(fails ? 1 : 0);
