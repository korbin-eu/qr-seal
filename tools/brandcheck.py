#!/usr/bin/env python3
"""Korbin brand check: the automated half of brand verification.

Given a domain, the brand name to show and a company number, it gathers what free official sources
say and writes a one-page dossier for the human reviewer. It never approves anything by itself:
every result ends with a reviewer decision, and any red or amber line means a closer look.

    python tools/brandcheck.py korbin.eu --brand Korbin --vat BE0123456789 [--lei ...] [--out DIR]
    python tools/brandcheck.py --recheck registry/log.jsonl      # daily: are listed companies still fine?

Sources (all free, no account needed):
  - the domain's own QR Seal key (DNS-over-HTTPS) and DNSSEC status
  - RDAP for the domain's age, where the registry offers it
  - the domain's home page: does it name the company or its number? (EU sites must show it)
  - VIES (EU VAT numbers: valid? registered name and address)
  - GLEIF (LEI: legal name, status, registration authority id)
  - KBO public search for Belgian companies (status, legal form, start date)
  - look-alike check against brands already in the registry log
Trademarks: when the brand differs from the legal name, the dossier links a TMview search for the
reviewer; automated EUIPO access needs a developer account and comes later.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import time
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qrseal.core import HOST_RE, LOOKUP_FAILED, Resolver  # noqa: E402
from qrseal.registry import replay_log  # noqa: E402

UA = "KorbinBrandCheck/1.0 (+https://korbin.eu)"
RED, AMBER, GREEN, INFO = "red", "amber", "green", "info"


def get(url: str, accept: str = "application/json", timeout: float = 12.0, limit: int = 2_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(limit + 1)[:limit].decode("utf-8", "replace"), r.geturl()


def get_json(url: str, **kw):
    status, body, _ = get(url, **kw)
    return json.loads(body)


class Dossier:
    def __init__(self, domain, brand):
        self.domain, self.brand, self.lines, self.facts = domain, brand, [], {}

    def add(self, level, check, text, **facts):
        self.lines.append({"level": level, "check": check, "text": text})
        if facts:
            self.facts[check] = facts

    @property
    def verdict(self):
        levels = {x["level"] for x in self.lines}
        return RED if RED in levels else AMBER if AMBER in levels else GREEN


# ---------------------------------------------------------------- name helpers
def fold(s: str) -> str:
    """Lowercase, accents off, legal-form words and punctuation dropped: 'Korbin BV' -> 'korbin'."""
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"\b(bv|bvba|nv|sa|sprl|srl|vzw|asbl|cv|comm v|gmbh|ag|ug|ltd|limited|llc|inc|sas|sarl|spa|s p a|bv|b v|n v|ab|oy|as|aps|plc)\b", " ", s)
    return re.sub(r"[^a-z0-9]+", "", s)


def skeleton(s: str) -> str:
    """Look-alike form: digits and letter pairs that read alike collapse to one shape."""
    s = fold(s)
    for a, b in (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e"), ("8", "b")):
        s = s.replace(a, b)
    return s


def distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def words(s: str) -> list[str]:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    return [w for w in re.split(r"[^a-z0-9]+", s) if w and fold(w)]


def names_match(brand: str, legal: str) -> bool:
    """Same name, or every word of the brand is a whole word of the legal name ('Colruyt' / 'NV Colruyt Group')."""
    b, l = fold(brand), fold(legal)
    if len(b) < 3 or not l:
        return b == l and bool(b)
    return b == l or set(words(brand)) <= set(words(legal))


# ---------------------------------------------------------------- checks
def check_key(d: Dossier, selectors):
    r = Resolver(timeout=8.0)
    found = []
    sels = list(selectors)
    try:  # the .well-known file lists every selector the domain publishes
        wk = get_json(f"https://{d.domain}/.well-known/qrseal.json", timeout=8)
        sels += [s for s in (wk.get("keys") or {}) if s not in sels]
    except Exception:
        pass
    for sel in sels:
        ki = r.find(d.domain, sel)
        if ki is LOOKUP_FAILED:
            d.add(AMBER, "key", f"Key lookup for selector {sel} failed (DNS error); try again later.")
            return
        if ki and ki.public_key:
            found.append((sel, ki))
    if not found:
        d.add(RED, "key", "The domain publishes no QR Seal key. Brand verification starts after the "
                          "domain is set up (that part is free).", selectors=sels)
        return
    pq = [s for s, k in found if k.alg.startswith("ml-dsa")]
    keys = ", ".join(f"{s} ({k.alg}, {k.source})" for s, k in found)
    if pq:
        d.add(GREEN, "key", f"Domain control proven: QR Seal key(s) published: {keys}.", keys=keys)
    else:
        d.add(AMBER, "key", f"Only classical keys found ({keys}); ask the customer to add a post-quantum key.", keys=keys)


def check_dnssec(d: Dossier):
    try:
        ans = get_json(f"https://cloudflare-dns.com/dns-query?name={d.domain}&type=SOA&do=1", accept="application/dns-json")
        if ans.get("AD"):
            d.add(GREEN, "dnssec", "DNSSEC is on and validates.")
        else:
            d.add(INFO, "dnssec", "DNSSEC is off. Not required, but recommend it: it protects the key record.")
    except Exception as e:
        d.add(INFO, "dnssec", f"DNSSEC status unknown ({type(e).__name__}).")


def check_age(d: Dossier):
    try:
        data = get_json(f"https://rdap.org/domain/{d.domain}", accept="application/rdap+json")
        reg = next((e["eventDate"] for e in data.get("events", []) if e.get("eventAction") == "registration"), None)
        if not reg:
            raise ValueError
        days = (time.time() - time.mktime(time.strptime(reg[:10], "%Y-%m-%d"))) / 86400
        level = AMBER if days < 90 else GREEN
        d.add(level, "age", f"Domain registered {reg[:10]} ({days:.0f} days ago)" + (": younger than 90 days, review closely." if days < 90 else "."), registered=reg[:10])
    except Exception:
        d.add(INFO, "age", "Domain age not available over RDAP (normal for .eu and some other registries); check the registrar if anything else looks off.")


def split_vat(vat: str):
    v = re.sub(r"[\s.\-]", "", vat.upper())
    m = re.fullmatch(r"([A-Z]{2})([0-9A-Z]{2,13})", v)
    if not m:
        return None, None
    cc = "EL" if m.group(1) == "GR" else m.group(1)
    return cc, m.group(2)


def check_vies(d: Dossier, vat: str):
    cc, num = split_vat(vat)
    if not cc:
        d.add(RED, "vat", f"{vat!r} is not a VAT number (expected e.g. BE0123456789).")
        return None
    try:
        r = get_json(f"https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{cc}/vat/{num}")
    except Exception as e:
        d.add(AMBER, "vat", f"VIES did not answer ({type(e).__name__}); check by hand: https://ec.europa.eu/taxation_customs/vies/")
        return None
    if not r.get("isValid"):
        if cc == "BE":  # small businesses under the VAT exemption are in KBO but not in VIES
            d.add(AMBER, "vat", f"VIES: {cc}{num} is not active for EU VAT. Fine for a VAT-exempt small business; KBO below decides.")
        else:
            d.add(RED, "vat", f"VIES: {cc}{num} is not a valid, active VAT number.")
        return None
    name = (r.get("name") or "").strip()
    addr = " ".join((r.get("address") or "").split())
    d.add(GREEN, "vat", f"VIES: {cc}{num} is valid: {name or '(name not published)'}, {addr or '(address not published)'}.",
          name=name, address=addr, vat=cc + num)
    return {"name": name, "address": addr, "cc": cc, "num": num}


def check_gleif(d: Dossier, lei: str | None, cc: str | None, num: str | None):
    try:
        if lei:
            rec = get_json(f"https://api.gleif.org/api/v1/lei-records/{urllib.parse.quote(lei.upper())}")["data"]
        elif cc and num:
            q = urllib.parse.urlencode({"filter[entity.registeredAs]": num, "filter[entity.legalAddress.country]": "GR" if cc == "EL" else cc})
            hits = get_json(f"https://api.gleif.org/api/v1/lei-records?{q}").get("data") or []
            if not hits:
                d.add(INFO, "lei", "No LEI found for this company (optional; an LEI makes later checks faster).")
                return None
            rec = hits[0]
        else:
            return None
    except Exception as e:
        d.add(AMBER if lei else INFO, "lei", f"GLEIF lookup failed ({type(e).__name__}).")
        return None
    a = rec["attributes"]
    ent, reg = a["entity"], a["registration"]
    name = ent["legalName"]["name"]
    ok = ent.get("status") == "ACTIVE" and reg.get("status") in ("ISSUED", "PENDING_TRANSFER", "PENDING_ARCHIVAL")
    d.add(GREEN if ok else AMBER, "lei",
          f"GLEIF: LEI {a['lei']}: {name}, entity {ent.get('status')}, LEI {reg.get('status')}, registered as {ent.get('registeredAs') or '?'}.",
          lei=a["lei"], name=name, entity_status=ent.get("status"), lei_status=reg.get("status"))
    return {"name": name, "lei": a["lei"]}


def kbo_unit_names(num: str):
    """Names of a Belgian company's active establishment units (a sole trader's trade name lives there)."""
    url = f"https://kbopub.economie.fgov.be/kbopub/vestiginglijst.html?ondernemingsnummer={num}&lang=en"
    try:
        _, page, _ = get(url, accept="text/html")
    except Exception:
        return []
    clean = lambda c: " ".join(html.unescape(re.sub(r"<[^>]+>", " ", c)).split())
    names, col = [], None
    for row in re.findall(r"<tr\b.*?</tr>", page, re.S | re.I):
        cells = [clean(c) for c in re.findall(r"<t[hd]\b[^>]*>(.*?)</t[hd]>", row, re.S | re.I)]
        head = [i for i, c in enumerate(cells) if c.lower().startswith("establishment unit's name")]
        if head:
            col = head[0]
        elif col is not None and len(cells) > col and "Active" in cells:
            name = re.split(r"\s+(?:Name in \w+, )?[Ss]ince\b", cells[col])[0].strip()
            if name and not name.startswith("No "):
                names.append(name)
    return list(dict.fromkeys(names))


def check_kbo(d: Dossier, num: str):
    """Belgian companies: the public KBO page (status, start date, legal form)."""
    url = f"https://kbopub.economie.fgov.be/kbopub/toonondernemingps.html?ondernemingsnummer={num}&lang=en"
    try:
        _, page, _ = get(url, accept="text/html")
    except Exception as e:
        d.add(AMBER, "kbo", f"KBO did not answer ({type(e).__name__}); check by hand: {url}")
        return None
    text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split())

    def field(label):
        m = re.search(re.escape(label) + r"\s*:?\s*(.{1,80}?)\s{1,}(?=[A-Z][a-z]+\s*(?:of|number|name|:)|Status|Legal|Start|Name|Abbreviation|Registered|$)", text)
        return m.group(1).strip() if m else None

    status = "active" if re.search(r"Status\s*:?\s*Active", text) else "stopped" if re.search(r"Status\s*:?\s*(Stopped|Ended)", text) else None
    start = (re.search(r"Start date\s*:?\s*([A-Z][a-z]+ \d{1,2}, \d{4}|\d{1,2} [A-Za-z]+ \d{4})", text) or [None, None])[1]
    form = field("Legal form")
    if form:
        form = re.split(r"\s+Since\b", form)[0]
    if status is None:
        d.add(AMBER, "kbo", f"KBO page could not be read automatically; check by hand: {url}")
        return None
    name = (re.search(r"\bName:\s*(.+?)\s+(?:Name in \w+, )?[Ss]ince\b", text) or [None, None])[1]
    commercial = [m.strip() for m in re.findall(r"Commercial name:\s*(.+?)\s+(?:Name in \w+, )?[Ss]ince\b", text)]
    web = (re.search(r"Web Address:\s*(\S+)", text) or [None, None])[1]
    if web and web.startswith("No"):
        web = None
    if name and "," in name and "Natural person" in text:  # "Michielsen, Sieghart" -> "Sieghart Michielsen"
        last, first = [x.strip() for x in name.split(",", 1)]
        name = f"{first} {last}"
    commercial = list(dict.fromkeys(commercial + kbo_unit_names(num)))
    shown = commercial if len(commercial) <= 5 else commercial[:5] + [f"and {len(commercial) - 5} more"]
    level = GREEN if status == "active" else RED
    d.add(level, "kbo", f"KBO: enterprise {num} is {status}" + (f", started {start}" if start else "") + (f", {form}" if form else "")
          + (f", name {name}" if name else "") + (f", trade name(s) {', '.join(shown)}" if commercial else "") + f". {url}",
          status=status, start=start, legal_form=form, name=name, commercial=commercial, web=web)
    if web:
        host = re.sub(r"^https?://", "", web.lower()).split("/")[0].removeprefix("www.")
        if host == d.domain:
            d.add(GREEN, "kbo-web", f"KBO lists {d.domain} as the company's website.")
        else:
            d.add(INFO, "kbo-web", f"KBO lists another website: {web}.")
    return {"status": status, "name": name, "commercial": commercial}


def check_site(d: Dossier, names, numbers):
    """EU rules make companies show their name and number on their site; look for either."""
    pages = [f"https://{d.domain}/"] + [f"https://{d.domain}/{p}" for p in ("impressum", "imprint", "legal", "contact", "privacy", "colofon")]
    seen = []
    for url in pages:
        try:
            _, body, final = get(url, accept="text/html", timeout=8)
        except Exception:
            continue
        flat = re.sub(r"[\s.\-]", "", html.unescape(re.sub(r"<[^>]+>", " ", body))).lower()
        hits = [n for n in numbers if n and n.lower() in flat] + [n for n in names if n and fold(n) and fold(n) in flat]
        if hits:
            d.add(GREEN, "site", f"The site names the company: found {', '.join(sorted(set(hits)))} on {final}.")
            return
        seen.append(url)
    d.add(AMBER, "site", "The site does not show the company name or number on its main or legal pages; "
                         "ask the customer to add it (EU sites have to), or check by hand.")


def check_lookalike(d: Dossier, log_path: Path | None):
    if not log_path or not log_path.exists():
        return
    brands, _ = replay_log(log_path.read_text())
    me = skeleton(d.brand)
    for dom, v in brands.items():
        if dom == d.domain:
            d.add(INFO, "lookalike", f"{dom} is already listed as {v['name']!r}: this is a rename or renewal.")
            continue
        other = skeleton(v["name"])
        if me == other or (min(len(me), len(other)) >= 5 and distance(me, other) <= 2):
            d.add(RED, "lookalike", f"Brand {d.brand!r} looks like {v['name']!r}, already listed for {dom}. Refuse unless it is the same company.")
            return
    d.add(GREEN, "lookalike", "No look-alike of an already listed brand.")


def check_brand_name(d: Dossier, legal_names):
    legal_names = [n for n in legal_names if n]
    if not legal_names:
        d.add(AMBER, "name", "No official company name found to compare the brand with.")
    elif any(names_match(d.brand, n) for n in legal_names):
        d.add(GREEN, "name", f"Brand {d.brand!r} matches the legal name ({legal_names[0]}).")
    else:
        q = urllib.parse.quote(d.brand)
        d.add(AMBER, "name", f"Brand {d.brand!r} differs from the legal name ({legal_names[0]}). It must be a trademark this company owns: "
                             f"check https://www.tmdn.org/tmview/#/tmview/results?page=1&pageSize=30&criteria=C&basicSearch={q}")


# ---------------------------------------------------------------- run
def run(domain, brand, vat=None, lei=None, selectors=("pq1", "qr1"), log_path=None):
    domain = domain.lower().strip()
    if not HOST_RE.match(domain):
        raise SystemExit(f"{domain!r} is not a plain domain name")
    d = Dossier(domain, brand)
    check_key(d, selectors)
    check_dnssec(d)
    check_age(d)
    vies = check_vies(d, vat) if vat else None
    if not vat:
        d.add(AMBER if not lei else INFO, "vat", "No VAT number given.")
    cc, num = split_vat(vat) if vat else (None, None)
    gleif = check_gleif(d, lei, cc, num)
    kbo = check_kbo(d, num) if cc == "BE" and num else None
    names = [x["name"] for x in (vies, gleif) if x and x.get("name")]
    if kbo:
        names += kbo.get("commercial", []) + ([kbo["name"]] if kbo.get("name") else [])
    check_brand_name(d, names)
    numbers = [f"{cc}{num}", num] + ([gleif["lei"]] if gleif else []) if num else ([gleif["lei"]] if gleif else [])
    check_site(d, names, numbers)
    check_lookalike(d, log_path)
    return d


def render(d: Dossier, entity: str | None) -> str:
    icon = {RED: "🔴", AMBER: "🟠", GREEN: "🟢", INFO: "⚪"}
    out = [f"# Brand check: {d.brand} on {d.domain}", "",
           f"Checked {time.strftime('%Y-%m-%d %H:%M %Z')} · automated verdict: **{d.verdict.upper()}**", ""]
    out += [f"- {icon[x['level']]} **{x['check']}**: {x['text']}" for x in d.lines]
    out += ["", "## Still to do by a person", "",
            "1. Proof of authority: a legal representative named in the company register signs the request "
            "(itsme or eID), or confirms the code from the letter sent to the registered office.",
            "2. Read the red and amber lines above; resolve or refuse.",
            "3. Decide: approve, ask for more, or refuse. On approve:", "",
            f"       qrseal registry log registry/log.jsonl add {d.domain} --name {json.dumps(d.brand)}"
            + (f" --entity {entity}" if entity else "") + " --evidence <this dossier's .json>", ""]
    return "\n".join(out)


def recheck(log_path: Path):
    """Daily: every listed brand's key and company still in order? Prints problems, exits 1 if any."""
    brands, _ = replay_log(log_path.read_text())
    entities = {}
    for line in log_path.read_text().splitlines():
        e = json.loads(line)
        if e.get("entity"):
            entities[e["domain"]] = e["entity"]
    problems = []
    for dom, v in sorted(brands.items()):
        if dom.endswith(".example"):
            continue
        ent = entities.get(dom, "")
        d = Dossier(dom, v["name"])
        check_key(d, ("pq1", "qr1"))
        if ent and not ent.startswith("LEI:"):
            check_vies(d, ent)
            cc, num = split_vat(ent)
            if cc == "BE":
                check_kbo(d, num)
        elif ent.startswith("LEI:"):
            check_gleif(d, ent[4:], None, None)
        bad = [x for x in d.lines if x["level"] == RED]
        problems += [f"{dom} ({v['name']}): {x['check']}: {x['text']}" for x in bad]
        print(f"{'PROBLEM' if bad else 'ok':8s} {dom} ({v['name']})" + ("" if ent else " [no entity on file]"))
    for p in problems:
        print("  - " + p)
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("domain", nargs="?")
    ap.add_argument("--brand"); ap.add_argument("--vat"); ap.add_argument("--lei")
    ap.add_argument("--selector", action="append", help="QR Seal key selector(s) to look for (default pq1, qr1)")
    ap.add_argument("--log", default=str(Path(__file__).resolve().parents[1] / "registry" / "log.jsonl"))
    ap.add_argument("--out", help="folder for the dossier (.md + .json)")
    ap.add_argument("--recheck", metavar="LOG", help="re-check every listed brand in this log")
    a = ap.parse_args(argv)
    if a.recheck:
        return recheck(Path(a.recheck))
    if not a.domain or not a.brand:
        ap.error("domain and --brand are required")
    d = run(a.domain, a.brand, a.vat, a.lei, a.selector or ("pq1", "qr1"), Path(a.log))
    entity = (split_vat(a.vat)[0] + split_vat(a.vat)[1]) if a.vat and split_vat(a.vat)[0] else (f"LEI:{a.lei.upper()}" if a.lei else None)
    md = render(d, entity)
    print(md)
    if a.out:
        out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
        stem = f"{d.domain}-{time.strftime('%Y%m%d-%H%M')}"
        rec = {"domain": d.domain, "brand": d.brand, "entity": entity, "checked": int(time.time()),
               "verdict": d.verdict, "lines": d.lines, "facts": d.facts}
        js = json.dumps(rec, ensure_ascii=False, indent=1)
        (out / f"{stem}.json").write_text(js); (out / f"{stem}.md").write_text(md)
        print(f"\nDossier: {out / stem}.md  (evidence sha256 {hashlib.sha256(js.encode()).hexdigest()[:16]}…)", file=sys.stderr)
    return 0 if d.verdict != RED else 1


if __name__ == "__main__":
    sys.exit(main())
