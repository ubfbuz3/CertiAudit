# -*- coding: utf-8 -*-
"""E17: Error analysis of the 147 false-compliant planted pairs.

The oracle judges 147 of the 1,155 adjudicated pairs COMPLIANT even though
the benchmark plants a violation in every pair. This experiment enumerates
all 147, extracts the decisive rule verdicts and a compact manifest
fingerprint per pair, and classifies the failure mechanism.
"""
import os, sys, json
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs


def agg(vs):
    if "VIOLATING" in vs:
        return "VIOLATING"
    if vs and all(v == "COMPLIANT" for v in vs):
        return "COMPLIANT"
    return "INSUFFICIENT_EVIDENCE"


def main():
    rules = build_rules()
    rmap = defaultdict(list)
    scoped_dirs = set()
    for r in rules:
        for d in r.dirs:
            rmap[d].append(r)
            scoped_dirs.add(d)

    pairs = []
    for dp, _, fs in os.walk(BENCH):
        for fn in fs:
            if not fn.endswith(".yaml"):
                continue
            fp = os.path.join(dp, fn).replace("\\", "/")
            d = fp.split("/")[-2]
            if d not in scoped_dirs:
                continue
            docs = load_docs(fp)
            vs = {}
            for r in rmap[d]:
                try:
                    vs[r.id] = r.check(docs, fp)
                except Exception:
                    vs[r.id] = "INSUFFICIENT_EVIDENCE"
            if agg(list(vs.values())) == "COMPLIANT":
                kinds = [x.get("kind") for x in docs if isinstance(x, dict)]
                pairs.append({"file": fp, "dir": d, "rule_verdicts": vs,
                              "kinds": kinds, "n_docs": len(docs)})

    by_dir = defaultdict(list)
    for p in pairs:
        by_dir[p["dir"]].append(p)

    out = {
        "n_false_compliant": len(pairs),
        "n_dirs": len(by_dir),
        "per_dir": {d: {"count": len(v), "kinds": sorted({k for p in v for k in p["kinds"] if k}),
                        "rules": sorted({r for p in v for r in p["rule_verdicts"]})}
                    for d, v in sorted(by_dir.items(), key=lambda x: -len(x[1]))},
        "pairs": pairs,
    }
    json.dump(out, open(os.path.join(OUT, "e17_false_compliant.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("false-compliant pairs:", len(pairs), "dirs:", len(by_dir))
    for d, info in out["per_dir"].items():
        print("%4d  %-70s kinds=%s rules=%s" % (info["count"], d, info["kinds"], info["rules"]))


if __name__ == "__main__":
    main()
