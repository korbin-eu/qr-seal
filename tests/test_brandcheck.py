"""Offline checks of the brand-name and trade mark rules in tools/brandcheck.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import brandcheck as b  # noqa: E402


def mark(name, owner, status="REGISTERED", office="EM"):
    return {"registrationOffice": office, "applicationNumber": "1", "status": status, "niceClasses": [9],
            "wordMarkSpecification": {"verbalElement": name}, "applicants": [{"name": owner}]}


def case(brand, legal, trade, marks, env="production", more=False):
    b.tm_search = lambda creds, br: (marks, more)
    d = b.Dossier("shop.example", brand)
    owns = b.check_trademark(d, legal, (env, "id", "secret") if marks is not None else None)
    b.check_brand_name(d, legal, trade, owns)
    return {x["check"]: x["level"] for x in d.lines}


CASES = [
    ("own mark", case("Zappo", ["Holding NV"], [], [mark("Zappo", "HOLDING N.V.")]), {"trademark": "green", "name": "green"}),
    ("own mark, namesake elsewhere", case("Zappo", ["Holding NV"], [], [mark("Zappo", "Holding NV"), mark("ZAPPO", "Other SA")]), {"trademark": "amber", "name": "green"}),
    ("somebody else's mark, squatted trade name", case("Nike", ["Jan Jansen"], ["Nike"], [mark("NIKE", "Nike Innovate C.V.")]), {"trademark": "amber", "name": "amber"}),
    ("owner calling itself like the trade name", case("Nike", ["Jan Jansen"], ["Nike"], [mark("NIKE", "Nike")]), {"trademark": "amber", "name": "amber"}),
    ("trade name, register clear", case("Korbin", ["Sieghart Michielsen"], ["Korbin"], []), {"trademark": "info", "name": "green"}),
    ("trade name, too many hits to read", case("Korbin", ["Sieghart Michielsen"], ["Korbin"], [], more=True), {"trademark": "amber", "name": "amber"}),
    ("trade name, no search done", case("Korbin", ["Sieghart Michielsen"], ["Korbin"], None), {"name": "amber"}),
    ("trade name, only test data", case("Korbin", ["Sieghart Michielsen"], ["Korbin"], [], env="sandbox"), {"trademark": "info", "name": "amber"}),
    ("test data never proves ownership", case("Zappo", ["Holding NV"], [], [mark("Zappo", "Holding NV")], env="sandbox"), {"trademark": "info", "name": "amber"}),
    ("dead mark of another", case("Korbin", ["A B"], ["Korbin"], [mark("Korbin", "X", "EXPIRED")]), {"trademark": "info", "name": "green"}),
    ("own application, not registered yet", case("Korbin", ["A B"], [], [mark("Korbin", "B, A", "APPLICATION_FILED")]), {"trademark": "info", "name": "amber"}),
]
MATCH = [
    (True, "Michielsen, Sieghart", "Sieghart Michielsen"), (True, "Colruyt Group N.V.", "NV Colruyt Group"),
    (False, "Colruyt", "NV Colruyt Group"), (False, "", "X"), (False, "Zappo S.R.L.", "Zappo BV"), (True, "Zappo", "Zappo BV"), (True, "ZAPPO B.V.", "Zappo BV"), (False, "Nike Inc", "Nike Retail BV"),
]

SPELL = [("QR Seal", {"QR Seal", "QRSeal", "QR-Seal"}), ("QRSeal", {"QRSeal", "QR Seal", "QR-Seal"}), ("Korbin", {"Korbin"}),
         ("Coca-Cola", {"Coca-Cola", "CocaCola", "Coca Cola"})]


def test_rules():
    for brand, want in SPELL:
        assert {x.lower() for x in b.tm_spellings(brand)} == {x.lower() for x in want}, (brand, b.tm_spellings(brand))
    for name, got, want in CASES:
        assert got == want, (name, got, want)
    for want, a, n in MATCH:
        assert b.owner_matches(a, [n]) is want, (a, n)


if __name__ == "__main__":
    test_rules(); print(f"brandcheck rules: {len(CASES) + len(MATCH) + len(SPELL)}/{len(CASES) + len(MATCH) + len(SPELL)} ok")
