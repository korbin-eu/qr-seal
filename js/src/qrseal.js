// QR Seal 1.0 reference verifier for JavaScript (browsers and Node 18+).
// An open standard by Korbin (https://korbin.eu). MIT licence.
// Mirrors qrseal/core.py byte for byte; both must pass test-vectors/qrseal-v1.json.
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SEAL_RE = /~qs([0-9])\./;
const ID_RE = /^[a-z0-9-]{1,32}$/;
export const ALGS = { qs1: new Set(['ed25519']), qs2: new Set(['ml-dsa-44']) };
export const MAX_BATCH = 65536;
const MLDSA_CTX = enc.encode('QRS2');

// ---------------------------------------------------------------- encoding
export function b64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function ub64u(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not base64url');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
/** Base36 number in its one canonical form: no leading zeros, at most maxLen digits. */
function ub36(s, maxLen = 8) {
  if (!new RegExp(`^(0|[1-9a-z][0-9a-z]{0,${maxLen - 1}})$`).test(s)) throw new Error('not canonical base36');
  return parseInt(s, 36);
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const NUL = new Uint8Array([0]);
const join0 = (...parts) => concat(...parts.flatMap((p, i) => (i ? [NUL, p] : [p])));
const u32 = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------- URL handling (mirrors Python urlsplit)
export function urlsplit(url) {
  let scheme = '', rest = url;
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(url);
  if (m) { scheme = m[1].toLowerCase(); rest = url.slice(m[0].length); }
  let netloc = '';
  if (rest.startsWith('//')) {
    const end = rest.slice(2).search(/[/?#]/);
    netloc = end < 0 ? rest.slice(2) : rest.slice(2, 2 + end);
    rest = end < 0 ? '' : rest.slice(2 + end);
  }
  let fragment = '', query = '';
  const h = rest.indexOf('#');
  if (h >= 0) { fragment = rest.slice(h + 1); rest = rest.slice(0, h); }
  const q = rest.indexOf('?');
  if (q >= 0) { query = rest.slice(q + 1); rest = rest.slice(0, q); }
  return { scheme, netloc, path: rest, query, fragment };
}
function hostname(netloc) {
  let h = netloc.includes('@') ? netloc.slice(netloc.lastIndexOf('@') + 1) : netloc;
  if (h.startsWith('[')) return h.slice(1, h.indexOf(']')).toLowerCase();
  const c = h.indexOf(':');
  return (c >= 0 ? h.slice(0, c) : h).toLowerCase();
}
export function canonical(url) {
  const p = urlsplit(url);
  if (p.netloc.includes('@')) throw new Error('URLs with userinfo cannot be sealed');
  let out = p.scheme ? p.scheme + ':' : '';
  if (p.netloc || p.scheme === 'https' || p.scheme === 'http') out += '//' + p.netloc.toLowerCase();
  out += p.path;
  if (p.query) out += '?' + p.query;
  if (p.fragment) out += '#' + p.fragment;
  return out;
}

export const MAX_LABEL = 64;
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
/** Labels are short plain text: no control, format (bidi) or line-separator characters. */
function checkLabel(label) {
  if ([...label].length > MAX_LABEL || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(label)) throw new Error('label not allowed');
  return label;
}
/** The host if netloc is a plain ASCII domain name with an optional port, else null. */
export function plainHost(netloc) {
  const m = /^([^:]+)(:[0-9]{1,5})?$/.exec(netloc.toLowerCase());
  return m && HOST_RE.test(m[1]) && m[1].length <= 253 ? m[1] : null;
}

export function parse(text) {
  const h = text.indexOf('#');
  const re = new RegExp(SEAL_RE.source, 'g');
  re.lastIndex = h;
  const m = h >= 0 ? re.exec(text) : null;
  if (!m) return { base: text, seals: [] };
  let base = text.slice(0, m.index);
  const rest = text.slice(m.index);
  if (base.endsWith('#') && base.indexOf('#') === base.length - 1) base = base.slice(0, -1); // the "#" that only introduces the seals
  const seals = [];
  for (const part of rest.split(/(?=~qs[0-9]\.)/)) {
    if (!part) continue;
    const v = part[3], f = part.slice(5).split('.');
    try {
      if (v === '1' && f.length === 4) {
        ub36(f[1]);
        seals.push({ v: 'qs1', selector: f[0], exp: f[1], label: checkLabel(dec.decode(ub64u(f[2]))), sig: ub64u(f[3]) });
      } else if (v === '2' && f.length === 6) {
        ub36(f[3]);
        seals.push({ v: 'qs2', selector: f[0], batch: f[1], index: ub36(f[2], 4), exp: f[3],
          label: checkLabel(dec.decode(ub64u(f[4]))), salt: ub64u(f[5]) });
      } else if (v === '1' || v === '2') seals.push({ v: 'qs' + v, malformed: true });
      else seals.push({ v: 'qs' + v, unknown: true });
    } catch { seals.push({ v: 'qs' + v, malformed: true }); }
  }
  return { base, seals };
}

// ---------------------------------------------------------------- messages and Merkle tree
const msg1 = (base, sel, exp, label) => join0(enc.encode('QRS1'), enc.encode(base), enc.encode(sel), enc.encode(exp), enc.encode(label));
const leafData = (batch, index, salt, base, label, exp) => join0(enc.encode('QRS2-LEAF'), enc.encode(batch), u32(index), salt, enc.encode(base), enc.encode(label), enc.encode(exp));
const msgRoot = (batch, sel, size, root, exp) => join0(enc.encode('QRS2-ROOT'), enc.encode(batch), enc.encode(sel), u32(size), root, enc.encode(exp));
export const leafHash = (data) => sha256(concat(NUL, data));
export function treeRoot(leaves) {
  const n = leaves.length;
  if (n === 0) return sha256(new Uint8Array());
  if (n === 1) return leaves[0];
  let k = 1;
  while (k * 2 < n) k *= 2;
  return sha256(concat(new Uint8Array([1]), treeRoot(leaves.slice(0, k)), treeRoot(leaves.slice(k))));
}

// ---------------------------------------------------------------- key and manifest lookup
const txtFields = (t) => Object.fromEntries(t.split(';').filter((x) => x.includes('='))
  .map((x) => { const i = x.indexOf('='); return [x.slice(0, i).trim().toLowerCase(), x.slice(i + 1).trim()]; }));

/**
 * Resolver: finds issuer keys and batch manifests.
 * local: { domain: { selector: "alg:key" | "" , _pq: "required" } }; manifests: { domain: { batch: manifest } }
 * doh: DNS-over-HTTPS JSON endpoint (default Cloudflare). Set useNetwork:false for offline/tests.
 */
/** Returned by Resolver.find when a key lookup failed (timeout, SERVFAIL): the result is UNAVAILABLE. */
export const LOOKUP_FAILED = Symbol('LOOKUP_FAILED');

export class Resolver {
  constructor({ local = {}, manifests = {}, useNetwork = true, doh = 'https://cloudflare-dns.com/dns-query', fetchImpl } = {}) {
    Object.assign(this, { local, manifests, useNetwork, doh });
    this.fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  }
  candidates(host) {
    const l = host.split('.');
    return l.slice(0, -1).map((_, i) => l.slice(i).join('.'));
  }
  async find(host, sel) {
    for (const dom of this.candidates(host)) {
      const entry = this.local[dom] || {};
      const k = entry[sel];
      if (k !== undefined) {
        if (!k) return null;
        const [alg, val] = k.includes(':') ? [k.slice(0, k.indexOf(':')), k.slice(k.indexOf(':') + 1)] : ['ed25519', k];
        return { domain: dom, publicKey: ub64u(val), source: 'local-trust', alg: alg.toLowerCase(), pqRequired: entry._pq === 'required' };
      }
    }
    if (!this.useNetwork) return null;
    for (const dom of this.candidates(host)) {
      const k = await this.dns(dom, sel);
      if (k === LOOKUP_FAILED) return k;
      if (k !== undefined) return k;
    }
    return this.wellKnown(host, sel);
  }
  /** Key; null for revoked or ambiguous; undefined for no record; LOOKUP_FAILED on a DNS error. */
  async dns(dom, sel) {
    let j;
    try {
      const r = await this.fetch(`${this.doh}?name=${encodeURIComponent(`${sel}._qrseal.${dom}`)}&type=TXT`, { headers: { accept: 'application/dns-json' } });
      if (!r.ok) return LOOKUP_FAILED;
      j = await r.json();
    } catch { return LOOKUP_FAILED; }
    if (j.Status === 3) return undefined; // NXDOMAIN
    if (j.Status !== 0) return LOOKUP_FAILED; // SERVFAIL, REFUSED, ...
    const recs = [];
    for (const a of j.Answer || []) {
      if (a.type !== 16) continue;
      const txt = (a.data.match(/"((?:[^"\\]|\\.)*)"/g) || [a.data]).map((s) => s.replace(/^"|"$/g, '')).join('');
      const f = txtFields(txt);
      if (f.v === 'QRS1') recs.push(f);
    }
    if (!recs.length) return undefined;
    if (recs.length > 1 || !recs[0].p) return null; // revoked, or several records: fail closed
    const f = recs[0];
    try { return { domain: dom, publicKey: ub64u(f.p), source: 'dns', alg: (f.k || 'ed25519').toLowerCase(), pqRequired: (f.pq || '').toLowerCase() === 'required' }; }
    catch { return null; }
  }
  async json(url) {
    const r = await this.fetch(url, { headers: { accept: 'application/json' } });
    if (!r.ok) throw new Error(String(r.status));
    return r.json();
  }
  async wellKnown(host, sel) {
    try {
      const d = await this.json(`https://${host}/.well-known/qrseal.json`);
      const k = (d.keys || {})[sel];
      if (k && k.includes(':') && !(d.revoked || []).includes(sel)) {
        const i = k.indexOf(':');
        return { domain: host, publicKey: ub64u(k.slice(i + 1)), source: 'well-known', alg: k.slice(0, i).toLowerCase(), pqRequired: d.pq === 'required' };
      }
    } catch { /* none */ }
    return null;
  }
  async manifest(domain, batch) {
    const m = (this.manifests[domain] || {})[batch];
    if (m) return m;
    if (!this.useNetwork) return null;
    try { return await this.json(`https://${domain}/.well-known/qrseal/batch/${batch}.json`); } catch { return null; }
  }
}

// ---------------------------------------------------------------- verification
const HEAD = {
  VERIFIED: (r) => `Verified: ${r.brand}`,
  SIGNED: (r) => `Signed by ${r.signer} (brand not verified)`,
  UNSEALED: () => 'Unverified code - check the address yourself',
  INVALID: () => 'Warning: this code has been altered',
  EXPIRED: () => 'This code has expired',
  NO_KEY: () => 'Warning: issuer key not found or revoked',
  UNAVAILABLE: () => 'Could not check this code right now',
  NOT_A_URL: () => 'Not a web address',
};
// Calm, plain sentences for screen readers and read-aloud scanners.
const SPOKEN = {
  VERIFIED: (r, l) => `Verified. This code is from ${r.brand}.${l}`,
  SIGNED: (r, l) => `Signed by ${r.signer}. The brand behind it is not verified.${l}`,
  UNSEALED: () => 'This code has no seal. Check the web address before you open it.',
  INVALID: () => 'Be careful. This code was changed after it was made. Do not open it.',
  EXPIRED: () => 'This code has expired.',
  NO_KEY: () => 'Be careful. The maker of this code could not be confirmed.',
  UNAVAILABLE: () => 'This code could not be checked right now.',
  NOT_A_URL: () => 'This is not a web address.',
};
function result(status, url, extra = {}) {
  const r = { status, url, host: '', signer: '', brand: '', label: '', expires: null, keySource: '', seal: '', postQuantum: false, warnings: [], ...extra };
  r.headline = HEAD[status](r);
  r.spoken = SPOKEN[status](r, r.label ? ` ${r.label}.` : '');
  r.safeToOpen = status === 'VERIFIED' || status === 'SIGNED';
  return r;
}

// Ed25519 public keys that must never be trusted: the 8 small-order points, plus the
// non-canonical sign-bit forms of x = 0 points. A small-order key accepts forged signatures.
const WEAK_ED25519 = new Set([
  '0100000000000000000000000000000000000000000000000000000000000000', '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '0000000000000000000000000000000000000000000000000000000000000000', '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa']);
/** True for keys that are the wrong length, non-canonical (y >= p) or of small order. */
export function weakEd25519Key(pub) {
  if (pub.length !== 32) return true;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? pub[i] & 0x7f : pub[i]);
  const hex = [...pub].map((b) => b.toString(16).padStart(2, '0')).join('');
  return y >= 2n ** 255n - 19n || WEAK_ED25519.has(hex);
}

function verifyQs1(seal, base, ki) {
  if (!ALGS.qs1.has(ki.alg)) return ['NO_KEY', `Key uses unsupported algorithm '${ki.alg}'`];
  if (weakEd25519Key(ki.publicKey)) return ['NO_KEY', 'The published key is not a valid Ed25519 public key'];
  try {
    return [ed25519.verify(seal.sig, msg1(base, seal.selector, seal.exp, seal.label), ki.publicKey, { zip215: false }) ? 'OK' : 'INVALID'];
  } catch { return ['INVALID']; }
}

async function verifyQs2(seal, base, ki, resolver) {
  if (!ALGS.qs2.has(ki.alg)) return ['NO_KEY', `Key uses unsupported algorithm '${ki.alg}'`];
  if (!ID_RE.test(seal.batch)) return ['INVALID'];
  const m = await resolver.manifest(ki.domain, seal.batch);
  if (!m) return ['UNAVAILABLE', 'Batch manifest could not be fetched'];
  let leaves, root, sig;
  try {
    leaves = m.leaves.map(ub64u); root = ub64u(m.root); sig = ub64u(m.sig);
    const ok = m.v === 'QRS2' && m.batch === seal.batch && m.selector === seal.selector && m.alg === 'ml-dsa-44'
      && m.size === leaves.length && leaves.length <= MAX_BATCH && m.exp === seal.exp && leaves.every((x) => x.length === 32);
    if (!ok || seal.index >= leaves.length) return ['INVALID'];
  } catch { return ['INVALID', 'Batch manifest is malformed']; }
  const leaf = leafHash(leafData(seal.batch, seal.index, seal.salt, base, seal.label, seal.exp));
  if (!eq(leaf, leaves[seal.index]) || !eq(treeRoot(leaves), root)) return ['INVALID'];
  try {
    return [ml_dsa44.verify(ki.publicKey, msgRoot(seal.batch, seal.selector, leaves.length, root, seal.exp), sig, MLDSA_CTX) ? 'OK' : 'INVALID'];
  } catch { return ['INVALID']; }
}

/** Verify scanned text. Returns { status, url, signer, brand, label, seal, postQuantum, warnings, headline, spoken, safeToOpen }. */
export async function verify(text, { resolver = new Resolver(), brands = {}, now = Date.now() / 1000 } = {}) {
  const { base, seals } = parse(text.replace(/^[ \t\n\r\f]+|[ \t\n\r\f]+$/g, '')); // ASCII whitespace only, same in every implementation
  if (/[\x00-\x20\x7f]/.test(base)) return result('NOT_A_URL', base);
  const p = urlsplit(base);
  const host = hostname(p.netloc);
  if (!['http', 'https'].includes(p.scheme) || !host) return result('NOT_A_URL', base);
  const warn = [];
  if (p.scheme === 'http') warn.push('Connection is not encrypted (http)');
  if (/[^\x00-\x7f]/.test(host) || host.split('.').some((l) => l.startsWith('xn--'))) warn.push(`Address uses look-alike characters: ${host}`);
  if (/[\\%]/.test(p.netloc)) warn.push('Address is written in an unusual way');
  if (p.netloc.includes('@')) warn.push('Address hides its real destination (user@host)');
  if (!seals.length) return result('UNSEALED', base, { host, warnings: warn });
  const known = seals.filter((s) => !s.unknown);
  if (!known.length) return result('INVALID', base, { host, warnings: [...warn, 'Seal format not supported'] });
  if (known.some((s) => s.malformed) || new Set(known.map((s) => s.v)).size !== known.length)
    return result('INVALID', base, { host, warnings: [...warn, 'Seal is malformed'] });
  let baseC;
  try { baseC = canonical(base); } catch { return result('INVALID', base, { host, warnings: warn }); }
  if (!plainHost(p.netloc)) return result('INVALID', base, { host, warnings: [...warn, 'Sealed codes must use a plain domain name'] });
  const order = [...known].sort((a, b) => (a.v < b.v ? 1 : -1));
  let last = null;
  for (const seal of order) {
    if (!ID_RE.test(seal.selector)) return result('INVALID', base, { host, warnings: [...warn, 'Seal is malformed'] });
    const ki = await resolver.find(host, seal.selector);
    if (ki === LOOKUP_FAILED) { last = result('UNAVAILABLE', base, { host, warnings: [...warn, "The issuer's key could not be looked up"] }); continue; }
    if (!ki) { last = result('NO_KEY', base, { host, warnings: [...warn] }); continue; }
    if (seal.v === 'qs1' && ki.pqRequired)
      return result('INVALID', base, { host, signer: ki.domain, seal: 'qs1', warnings: [...warn, `${ki.domain} requires post-quantum seals; this seal is classical`] });
    const [st, info] = seal.v === 'qs1' ? verifyQs1(seal, baseC, ki) : await verifyQs2(seal, baseC, ki, resolver);
    const w = info ? [...warn, info] : warn;
    if (st === 'INVALID') return result('INVALID', base, { host, signer: ki.domain, seal: seal.v, warnings: w });
    if (st === 'NO_KEY' || st === 'UNAVAILABLE') { last = result(st, base, { host, signer: ki.domain, seal: seal.v, warnings: w }); continue; }
    const expires = seal.exp !== '0' ? ub36(seal.exp) : null;
    const extra = { host, signer: ki.domain, label: seal.label, expires, keySource: ki.source, seal: seal.v, postQuantum: seal.v === 'qs2', warnings: w };
    if (expires && now > expires) return result('EXPIRED', base, extra);
    const b = brands[ki.domain];
    return b ? result('VERIFIED', base, { ...extra, brand: b.name }) : result('SIGNED', base, extra);
  }
  return last;
}
