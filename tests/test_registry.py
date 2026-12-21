"""Brand registry: Python must agree with test-vectors/registry-v1.json."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qrseal.registry import load_registry
d = json.loads((Path(__file__).resolve().parents[1] / "test-vectors" / "registry-v1.json").read_text())
ok = 0
for c in d["cases"]:
    try:
        got = sorted(load_registry(c["doc"], now=d["now"], keys=d["keys"]))
    except ValueError:
        got = None
    assert got == c["brands"], (c["name"], got, c["brands"])
    ok += 1
print(f"registry: {ok}/{len(d['cases'])} passed")
