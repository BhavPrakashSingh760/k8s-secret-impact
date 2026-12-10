"""Build a synthetic large report by cloning real secret records (names/namespaces rewritten).
usage: python3 tests/synth_large.py IN.json OUT.json [N]
Used only to check dashboard render performance; the output is not real scan data."""
import copy, json, sys

src, dst = sys.argv[1], sys.argv[2]
n = int(sys.argv[3]) if len(sys.argv) > 3 else 5500
rep = json.load(open(src, encoding="utf-8"))
base = rep["secrets"]
out = []
i = 0
while len(out) < n:
    s = copy.deepcopy(base[i % len(base)])
    k = i // len(base)
    if k:
        s["namespace"] = "%s-%d" % (s.get("namespace", "ns"), k % 120)
        s["name"] = "%s-%d" % (s.get("name", "s"), k)
    out.append(s)
    i += 1
rep["secrets"] = out
json.dump(rep, open(dst, "w", encoding="utf-8"))
print("secrets", len(out))
