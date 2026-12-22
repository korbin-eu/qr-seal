# Brand registry log

`log.jsonl` is the public, append-only record of every brand that turns green in QR Seal scanners:
one JSON line per addition, rename or removal. Lines are never edited or deleted. Each line
carries the SHA-256 of the line before it, so a changed, dropped or reordered entry breaks the
chain for everyone to see.

The signed registry the scanners read, [`site/brands.json`](../site/brands.json), is built from
this log and names the log's size and last hash. CI checks on every push that the two match:

    qrseal registry audit registry/log.jsonl site/brands.json

How a brand gets here: see "Brand verification" in [SPEC.md](../SPEC.md#brand-verification).
Spotted a brand that shouldn't be listed? Open an issue or mail hi@korbin.eu; clear
impersonation is removed within 24 hours.
