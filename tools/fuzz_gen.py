"""Differential fuzzer, part 1: mutate the conformance vectors and record what the Python verifier says.
Usage: python tools/fuzz_gen.py SEED COUNT OUT.json, then: node js/test/fuzz.mjs OUT.json"""
import json, random, sys
sys.path.insert(0, '.')
from qrseal.core import Resolver, verify
d = json.load(open('test-vectors/qrseal-v1.json'))
R = Resolver(local=d['trust'], manifests={(dom, b): m for dom, bs in d['manifests'].items() for b, m in bs.items()}, use_network=False)
seeds = [c['input'] for c in d['cases']]
rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 7)
alphabet = list("~#.?/:@\\%-_ABCxyz019qs") + ["\u202e", "ο", "\ufeff", "\t", " ", "~qs1.", "~qs2.", "#", "@", "\\", "%2e", ":443", "xn--"]
out = []
for i in range(int(sys.argv[2]) if len(sys.argv) > 2 else 4000):
    t = rnd.choice(seeds)
    for _ in range(rnd.randint(1, 3)):
        op = rnd.random(); pos = rnd.randrange(len(t) + 1)
        if op < 0.4: t = t[:pos] + rnd.choice(alphabet) + t[pos:]
        elif op < 0.7 and len(t) > 1: t = t[:pos] + t[pos + 1:]
        elif op < 0.85: t = t[:pos] + t[pos:].replace(".", "", 1)
        else:
            a, b = sorted(rnd.sample(range(len(t) + 1), 2)); t = t[:a] + t[b:] + t[a:b]
    r = verify(t, R, d['brands'], now=d['now'])
    out.append({"input": t, "status": r.status, "signer": r.signer, "url": r.url})
json.dump(out, open(sys.argv[3] if len(sys.argv) > 3 else 'fuzz-cases.json', 'w'), ensure_ascii=False)
from collections import Counter; print(Counter(o['status'] for o in out))
