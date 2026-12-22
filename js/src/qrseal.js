// QR Seal 1.0 reference verifier for JavaScript (browsers and Node 20.19+).
// An open standard by Korbin (https://korbin.eu). MIT licence.
// Mirrors qrseal/core.py byte for byte; both must pass test-vectors/qrseal-v1.json.
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SEAL_RE = /~qs([0-9])\./;
const ID_RE = /^[a-z0-9-]{1,32}$/;
export const ALGS = { qs1: new Set(['ed25519']), qs2: new Set(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) };
// ML-DSA parameter sets (FIPS 204). The signature only lives in the batch file, so a stronger
// level makes printed codes no bigger.
const MLDSA = { 'ml-dsa-44': ml_dsa44, 'ml-dsa-65': ml_dsa65, 'ml-dsa-87': ml_dsa87 };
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
// The last label (the TLD) must contain a letter, so an IP address is never a host a verifier fetches from.
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.(?=[a-z0-9-]*[a-z])[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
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

/** Shown on every code that passes on a classical (Ed25519) seal alone. In December 2026 the NSA
 *  put 256-bit elliptic curves, Ed25519 included, on its replace-now list. */
export const CLASSICAL_WARNING = 'Classical seal (Ed25519): ask the issuer to move to a post-quantum seal';

const MAX_JSON = 4_000_000; // same limit as the Python verifier

export class Resolver {
  constructor({ local = {}, manifests = {}, useNetwork = true, doh = 'https://cloudflare-dns.com/dns-query', fetchImpl, cacheTtl = 3600 } = {}) {
    Object.assign(this, { local, manifests, useNetwork, doh, cacheTtl });
    this.fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
    this.cache = new Map(); // keys and batch files are reused for cacheTtl seconds: fewer fetches, less scan tracking
  }
  async cached(key, fn) {
    const hit = this.cache.get(key);
    const now = Date.now() / 1000;
    if (hit && now - hit.t < this.cacheTtl) return hit.v;
    const v = await fn();
    if (v !== LOOKUP_FAILED && v !== undefined && v !== null) {
      if (this.cache.size > 512) this.cache.clear();
      this.cache.set(key, { t: now, v });
    }
    return v;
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
      const k = await this.cached(`k|${sel}|${dom}`, () => this.dns(dom, sel));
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
    const len = Number(r.headers && r.headers.get ? r.headers.get('content-length') : 0);
    if (len > MAX_JSON) throw new Error('too large');
    const text = await r.text();
    if (text.length > MAX_JSON) throw new Error('too large'); // a batch of 65,536 leaves is ~3 MB
    return JSON.parse(text);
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
    return this.cached(`b|${domain}|${batch}`, async () => {
      try { return await this.json(`https://${domain}/.well-known/qrseal/batch/${batch}.json`); } catch { return null; }
    });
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
    const ok = m.v === 'QRS2' && m.batch === seal.batch && m.selector === seal.selector && m.alg === ki.alg
      && m.size === leaves.length && leaves.length <= MAX_BATCH && m.exp === seal.exp && leaves.every((x) => x.length === 32);
    if (!ok || seal.index >= leaves.length) return ['INVALID'];
  } catch { return ['INVALID', 'Batch manifest is malformed']; }
  const leaf = leafHash(leafData(seal.batch, seal.index, seal.salt, base, seal.label, seal.exp));
  if (!eq(leaf, leaves[seal.index]) || !eq(treeRoot(leaves), root)) return ['INVALID'];
  try {
    return [MLDSA[ki.alg].verify(sig, msgRoot(seal.batch, seal.selector, leaves.length, root, seal.exp), ki.publicKey, { context: MLDSA_CTX }) ? 'OK' : 'INVALID'];
  } catch { return ['INVALID']; }
}

/** Trim ASCII whitespace only, in linear time (a regex for the end can be quadratic on long runs). */
function asciiTrim(s) {
  const ws = (c) => c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
  let a = 0, b = s.length;
  while (a < b && ws(s.charCodeAt(a))) a++;
  while (b > a && ws(s.charCodeAt(b - 1))) b--;
  return s.slice(a, b);
}

/** Verify scanned text. Returns { status, url, signer, brand, label, seal, postQuantum, warnings, headline, spoken, safeToOpen }. */
export async function verify(text, { resolver = new Resolver(), brands = {}, now = Date.now() / 1000 } = {}) {
  const { base, seals } = parse(asciiTrim(text)); // ASCII whitespace only, same in every implementation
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
    const extra = { host, signer: ki.domain, label: seal.label, expires, keySource: ki.source, seal: seal.v, postQuantum: seal.v === 'qs2', warnings: seal.v === 'qs1' ? [...w, CLASSICAL_WARNING] : w };
    if (expires && now > expires) return result('EXPIRED', base, extra);
    const b = brands[ki.domain];
    return b ? result('VERIFIED', base, { ...extra, brand: b.name }) : result('SIGNED', base, extra);
  }
  return last;
}

// ---------------------------------------------------------------- signed brand registry
/**
 * Pinned brand-registry keys: key id -> "alg:base64url public key". Only a registry signed by one
 * of these keys can turn a verdict green ("Verified: <brand>"). The private key never leaves
 * Korbin's signing machine.
 */
export const REGISTRY_KEYS = {
  'korbin-2026': 'ml-dsa-87:EYGgQzhQqWa_Z0GqRnkHbmDxh1r9RP5DzGO7JwQlzqCs7gOmy1O7YfEXbbvqc-jSLCJkGxLT4ASadirEU6WLrRJdOra4UZmgalqVzArP5jO-jJ34mKIK60JZkY6ozJy7fdXlPE4wbL_Hvthsti8W_OHdGWuuz8DVUYrnXqlV8AODdVN4zk3BmW7jcHW2tmo7oUi737-TisLqrB_SrCoajbOMwpCeFk4rg5H-MEsVfB9Fb4EfIqbTXpHIbGkNOiz43q1dfbox7YguGxoXvQmtyE8cuXOJhCWuZHCMssHc8tGj9h8YanpC0uC7IDNw30kMGVdsNHdGAa1lABg4gIXDs_FtZ4xUCRSa633RVAYnlI9x9A4xYyl86FXJNyJnxPNCDppCFewXrvx_i_GE1s1FWZnjb_hiJa_dEpYLefeC4yO-34s7lE0g__xmCifhg5NAES-h_yj-BxEvPHffz33YPC7F3L8goKqd18R7k2n2Zm74VYb4RxYN4w2Eyz2nmvb8sul3JFb2wj9ufegmSdj_KdMdkGQ8TnQg35aHxvLjW7lslnImT00cKv8xAUTruYWW3axRhCpzuQbDA_vT7NqxmRfLirIi5LSWnApppusfdSm5GYON2SqphRX_GAGPA4OkjOwj8vHWHbEwO655KmM-9ROcxC3aQqqLdyZ9MH-6oVxRldzMGdXierEQptGENBlfttf2nFGhogcJV9qTN2yAU-823ohNrXZk-T2ID-njmZrwsoethJf-AjdEQjVddG-L4FeO0NNM763BZX3uAv2FqRmesC-RYCP1veFfmel-Wp9C-gXrr28K8keKIk-x6SfpHt4LXIsYu0KI2y1fzrbBEccFXorI22HV9TqxNND-dGzCIy06WRgcF2-KlbTmayHFTfeS1ZrmOonvkHzMOtCA8tEBOnP2x_4907Cq9V0WC8tLgD1klB4LfF4nI2AohSoLfPzZi-6-17I0xb938TXzLUAB-Y2PlZRl7Ijkp8AZk2lflRIVkCsquy6F-mZz6hahQ0DqrUt3RZucAkzLzWf-25dszbFpUWMLI8IEWNEsfOZC23rGeZGNURlJ7S7XDBIGJ9rulmM-n9qc9l4MBcfBMSOntQsTydjfKO0b274fQnACYoWuonitt-IrY6_5lqaHjirk_MC4CpLHgB6fn9Te1x5dhOyiABGyMsrTS32TJfKZ2KvPahsn6N4151WwvG4MJYgq24TnKSrenyIbPZJDSoOaaL8lKaJp2YzJFqqo5xjfR7SdIU41BZhTZ7nH9vkSB5yfORMW0jKuCQegIfpIH48b5aHof9LATkaaEtOkN46jXZQ3hkI-FpFSfQ2DyVhPVmZmJC6C8-rorQF6xsIgr_rPM2Dav373ibKA4WQO2yf7DvUqORVZnD7uun-qeqNkj9eob6MKHr6RATprx-efRtvhV3TwYl7XXKPHmDHDjfWM_X8LPhoRI8zwgMzenJuRB2BPeWKH9vlskKeDV7WXWhRa1vY_YcX31CSZP2P9TkmioOavpJC1MY1ufBG4OTRiRMnuR4UeThzG9k34rvOkvZNxMgBHGmgkmBBytyQRTX2-SUru9ItHG1-sTWb0-3nLFkeJ7SoUW3Ro8H-eJsfmCmNHp3jfgSs8Q5tulJKfcQLecL96X7BMlv75yjjDbaGZf3RvHcig6JiLzccTUTmyvjEN3uQX1iO7DGE0g6xg9F9MgIkj-vwMrjKTGuj7OxzoxtIXSQ9wTfzhoK7Y5XKBj62SFy48tuR6MHy-Whvzv5asZDIuOUueqGeXY_qvIkJy7LITi0C1HmUszfUwISY9c7uVI2eZPGmW8bHuaZjjgOwBJa0q7b-kgA1op4GRfcbq0Em89dpD099jyTnMXC6G1vzCL5-erLfwwK3scgxQ_Jhqoj6P9Fszfcb1gpuBBnVd5iZckJ6yAnGevJ7SQq0t442zrahbnvn7HGkxpKWJHxuM8sG-vuWR40XFJDGehZHAqb0-3GNEk6bzR7WZJOaebjSgv1AvluLv5GAt2ZXaWkgC4jljOmD8kYdtr3l97drjBLmBcHvvJs4LqXtWkoXsX4dhZ_I4M1A0buuIobTBos2-3noQu9QSdsbc8-RiztvEK072_4Z2mSH4JR2322W9mKh4MUsFw7nZTBcY3D9N6NjkYZ2456QvCy90whjrU9U9pN8P6IrqGulKNyGBAJ5EcnBV-QNB8QDJxLx1HD7ALfwlRgrY85xl5x1jMqsbCI20xkr5ammdYhi9DEJSQ8h8mGh6lvXfMxzfken1f4LpFTejXvse3jWFe-W0iPalBHaikMYupqwfcDKAuPBXIz8zNm_GC_Xmi04ViQNHSXao4_9h8Zb7hBi3hJNUhLahyeKhUZiuKxZeJmj52NZFJMPMV2YqPEGaTfPKhIUF-ZYb4AVMiq4QDnQQLee04Dtr8TFhPQY_cC3YIOttFM7t1h85UjUpMU8w0r1IqH4fd9d5mmOf6r-Vpr0XFb_SZS0NC_2hgDRkVtHvC-YkGL0EKRa_eHQLL-QIkwfxdQClhMnNqbgfaX7Mr4uT3C08CTo6e83hxVUqpTM2ypODkP8Yi-WUnzET9txNT_3GVV7HVpA23KjtoYP5WVQAWksYlIsSHVRYbz0R8elbb9RNG_NFh8wmN9m94btlc5xau1EUGi9VVFz-ITlYzlMEZRt4y3F7gJid-Is9ehJxgoL85hO6fq0_RLLaqUdRD_FW_rbqmDYCtgvGFNF0d9O9TsMninNKCsxKhR4Gx61Gkf5zzSo2eo5K4gfiCO2LaXRMJfC2b-HCoDSWBGje89fRceRvenDFv0GuLvM695YoIZcYGWWPSXgnUBj0U1lTvp6EbbEZDgBhl7Q5R-_V41COEMpO0MOgzt4_DIjekcEkf3yC2ZmKGawDPvLAmsrCEVRS2amJvegE_Kwbh-zjRjofomIJ51490GCBG-DL88JHk5MIqFuV_ZsqlEysoevtWCRyuINDIOmu0QUIr9nty3D1ekXQeegsCsaRbY8DkaG-hvSPEuZqt_N97hmEfrMTjZbJm4EGEq7mVN7HRAdCwKSqzXyTC1dfIIPo0FoxfVbiPeljcXLRt2iREV7NXTf5x9U9qd2YFToHl3Il6eUpwZAWauO9dO8lr22g4QwAqpU08s4kcMX0lhoLy1pnyVc_sqEVFfG26vHTnd_Z1oxKlk1pMA-yZNv21L9xlilO7PJtZS33lTJe86MyW1H8Qvr6f7f_tB-W8lHNwZ4DMB9DWtbfigOk-Hwqk8XaAd5kiJgV8fL2Re5zhL_rPYzldGzjC96S4BjGlw0TgUL9DAgwwLK1C9RO7Ve3dA_5fSYMYchLQThwEHFSoKfAq5ApsRAZnsgGOrqOPxb7-Xe_DAtAU8cgRDGnJJ-GV2PrE7208rPFpxxgTrcI44amkDxpYvZapoiiQcMKR2asxIQdbv4r3156DQ_KR2w5ye_0',
  'korbin-2026-b': 'ml-dsa-87:bsKTTBaNvXQ0MUIQnybUtO-GLiEadtt6GKi46MiAug7QHN0cq_05IPG6z1IZ13-y1Nu7sJYix9mO76VMvM9Sb8_Ca-TWxWaXkJBLKe6o2dBmmM4tw4YWXCG-7kc3tGSUUT7wZjui2x9QMoDvY08eLYxUsn00r7gY0oBR6HkEHV3r_TOz0aADZanWEwois7ekV26Ua7Hsg7YqYp92vlMKGptlSMKcmZC49-WADxvnpZDQMcd1YWfklICWEjmL-LPCoaDwgYJ0h68lhe8zBjHkBa9wxZtk03N1AjMsdBx_AtFPh83kvOAY2OyDCBsOuiNmhtRJ6KcvwBinZFYA4uYnQncdEVq6o5sByAYqOzIw-xRedlEpFCXBIyVUUBl9DuU4RB8nxtplbCUnjmIRh9QPvftGbTNd68FhtGlmtu32a_SoyQzzVA-EG-OiVv_tiABUrZ0Olg-8DtI5dKP91-MmSwciWJeSixGQClXNdaPw-WR9eBM6WxTxLaa06PQDEdpMhB8Pc6DOVXePQip_41JFEcpE0CeJC5_nBZ3yMwfg4xTstHESL3CmHX_tT_BG1gakYHz1iQZhDdpp2lMk13Y1YfYEty_gZle-q1LXA9_hAnQDs_b_6bp6y-gOMXy5PVQ05kvb0yIE2vuFMipjkNNf95itSuzQ-4W_JvwXsDTTOOTk_Tg6BgntNTn5tzw4-nUL0Oi8-R7oHn3Uk5Mr9MpH8BsW8dyxK54W4Iz3k5bMitVoI7uP617MeEqE9KyZU38hFSctUdiUuo3N766-lIyIQ00TCGVl3uhvGXrrH13wDqR0-RDPuMV9bCSJDwI1YRKU62EdbJlcOjOK5XiA4v6PhiP0b9g2Vi0Q8aABRc2Lmv2UPOWWwI-eHMdnSWxDQsYCKbcw6MIEM_3cYj0erMwyg226LaxD7zh69JVJ45RYvLXNivGO6avdhHv_Pv2JJtZb-gTUDfTvGkjrBj12Qj4zmaeZuMZ4WrpCObKwx2X5ahOmsC0wbQHZvCl40VaYGi9W6XYtuc0kvDO6xznXlP2Pu_tPrMTsKhO-IMBaA9Q4urXCpJNRIdiY0JwwSRqSHsLqp-68Eo8rnIbWjBeN0bGGhEqWxpLY2kITewqu1ttHhp7V_nbiFu9rv-wCrS3XYaLYkK2DJepJzFmiQeOWDCl50VNZYIuLfZxpo5p1JVM1SAoRgv_gYf0la4mnliyk2ZkfjCWPERo6rDsDGZ_c77HdiPkMN3Jw39N0Kp1zm9PluMgol9doZkY0jGGugmtLz0xEwrS3nrbsYofyQaGnHHIm6cs27-FtWfuFLQPQcuf7wjWd7Kt_GzGt42YXCrM4BbIYPYbfTK_yluJ5Bb6ngzL0B0jmcy-DSdb8nTFJOTgyS-3mPsIfT9S-RrcMXS9Sbr9FBJ1PCpGL-vrJMcMaA_4kAollY8QyRnVW0L8yDqA92YqFbPrm8icNf6Ejv61p8NPbkHllBWj2Zqze7L1BMtH7ROVdkrccgzepBuueO4FZnm1pqNTEmbw8mIGYm42WinJYoj2oYRaB-hKP-727nl6QHGi1FPE4F7W5hkfYvmkwQVgpeXM8x8cLd0EorXTSyQftFLSBF559jpzCwO59jYbHowODqqaEeHUkA_uYCSFwJLzUjRITKLMnVtN377jkJwt7DZpWmcxtSGthpelBq2c_OKcC9Z6HS4LuMRGNMLl4Rvm67BNg8yjplQZqKR18iNuOMkU_PHPvUxcQojy7ttbSY6XoQy9C2QT1VX_LQ-vX6k9n2NrzCKt_PsGwztTlJSXz9CMbvjLOruo4ir1LpilCzqeodOsDTZOokxC3J3JcaPUFnHbEjkT24bYPrvMpaIv0qeYKsQapKtTZQAbgDm7nQVy9e2ivYhLgysEHjuLEeknxS3DqQhOG1OQzLqiTjcKF64CJUmOmh3zglPOGTOV8rTArm74oWHtjSwKoDnjdHgG1JHgaHXM99mYZg3oGl8Cm4EnB6plTvgeQWr0wovO-aG45NOn5Z91SOPYP-EwHfwSEObZCn5NKfYxkYGKQlRvBe7FIOjTGbAoaWVmYRWXOtbC-bBELGzG5YMbCN16fAlQy-HZT-yaTxJ6p-X6qOHr2EDuQvyK-LswLTBF41E98x9VHucifR9yWvBNIE-R2vh1KuHPmZT6t9xqBCQWfh7ygLQU6D6T6VmdYCDNmVr8sanvbPhdgv9f1UIEri0yUF-o6FnBWpBAGzsgxvAX22-fpDBnYzxWoh0fjHOwZSevPPH6xF2lGigZAQWqQkUOvyrs9TI-HsJC2cN3rMwImu1NpBVDedLYiAjOkc-9eqRPR9XUC_uX1iYxXfWzPY7nJC8GNR8pJSgbppKheMxDoyRR7zQIwQqyJZbJuceDMp3cF9IcbbqLWpZwQUr8q4w9nxYZquyG5Anw8BzhvtWQqZ93XejAbTURQTVdZYZLESqOCUrmLU88hFkXqIimC7eLwHh6MtGKrqyiXgFxrmZ9IdwEoVV1R04F3-sJ3gVLGMiTweEfNWLJ1Ur9rfo2RmSWz8ssW5nxtYXddPvdOMttGTqsFvN_0lufgh57PW4_5mQ3G9UMIX0-iIPoEX6AZ9fWnJdRLK1AkoSA-tDyj8lfi54Q9-SvnurMQ5HRG-17RIojhrkS6I_E99_njBBkCay9UZsPEmO-PnsPeW1SdccWGoXKG0SCr8kILXKbxw83fPTxVXwUCWd9s6P8W76nV6yPmsK7ekh4Uib_P10isyZOvugPrjHbOSFFEsVLOH7cLmTIpnjX0R52i1ooAfHkfVjbrDCzedlnAhcWZlm1QYtD9KdJ20neodsdPkEX69BcD07FO5-mcKtRZI6DiISNW4hVui2B2SUBfzN-6zd3qY4UmJDrholT9eQbcYnnVcB0Tim3II7MJtaOU7aMyJTvfCttv5PY8SAMClRFmzUg_I8svKS0FEJjRTaxYsmBc_xIfiZjmvsDqwrAlVfTKA9SPhUH7WGqIlnB00MvSGRlCrhEC8Re_ffQx6ZLUCwRzEY6YwrE5YREA5BJwbKF1_E-NbOTowAUHlci28Ki6_r_jWYZW9l0mLXNDBYU8qm_QHNi8bz8F0ljS3BxXjSNla-6U1RmfLS2DFm9_hDf4sZJjlR4vXKeWypiRbTI9xiIB7veBUh2IDaFsBl0-vmiZj23A5svffSQPeo1C6HGACefpuagas7OTW3GTd18C3hKg7CZ1Z5S0goZ4KbyqEeFUCzFKr6AgT_xcgr0kWGDfDJwWoKCY2FzCvf35dF9jjKTn-l700a4fHKSkUn_o7dYYWoWGJxkpzAzdECdFdil71D5MQBwCYxPQ-J6kaCx6HsL6AmjTq9bpKYNbke5omXSJAEVBppvhbaVqgu8dzOYcRo0-DN6dBmEQV7-A0ZM0bhbZTQ1EuabGrDN68b_0VY7_xG5j_mvzmx3PWjw7BPye6DerbwG_-wA8', // backup key, kept offline on a second machine
};
const REGISTRY_CTX = new TextEncoder().encode('QRB1');
/** Longest validity a scanner accepts: Korbin signs for 30 days and re-signs weekly. */
export const REGISTRY_MAX_DAYS = 45;

/**
 * The brands of a correctly signed, unexpired registry file. Throws otherwise; callers should
 * then use no brands at all (every valid code shows as "Signed by <domain>", never green).
 */
export function verifyRegistry(doc, { now = Date.now() / 1000, keys = REGISTRY_KEYS } = {}) {
  if (!doc || doc.v !== 'QRB1' || typeof doc.payload !== 'string') throw new Error('not a QR Seal brand registry');
  const pinned = keys[doc.key];
  if (!pinned || !pinned.includes(':')) throw new Error('registry signed by an unknown key');
  const i = pinned.indexOf(':');
  const impl = MLDSA[pinned.slice(0, i)];
  if (!impl) throw new Error('registry key algorithm not supported');
  let ok = false;
  try { ok = impl.verify(ub64u(doc.sig), new TextEncoder().encode(doc.payload), ub64u(pinned.slice(i + 1)), { context: REGISTRY_CTX }); } catch { ok = false; }
  if (!ok) throw new Error('registry signature does not verify');
  const p = JSON.parse(doc.payload);
  if (!Number.isInteger(p.issued) || !Number.isInteger(p.expires)) throw new Error('registry dates malformed');
  if (p.expires - p.issued > REGISTRY_MAX_DAYS * 86400) throw new Error('registry validity is too long');
  if (!(p.issued <= now + 300 && now <= p.expires)) throw new Error('registry is expired or not yet valid');
  const b = p.brands;
  if (!b || typeof b !== 'object' || !Object.values(b).every((v) => v && typeof v.name === 'string')) throw new Error('registry brands malformed');
  return b;
}
