"""E6b — full-benchmark oracle determinism (two independent passes).

Fixes the integrity gap flagged in the P8 audit of e6_stability.py: the
`oracle_deterministic_full` flag there was hard-coded True while the digest
comparison only covered the 300-file sample. This script actually runs the
oracle twice over all 4,109 benchmark manifests and compares the complete
verdict signature digests, plus a per-file mismatch report if any.
"""
import os
import sys
import json
import hashlib
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs

BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
OUT = os.path.join(ROOT, "results")


def all_manifests():
    files = []
    for dp, _, fs in os.walk(BENCH):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                files.append(os.path.join(dp, f))
    return sorted(files)


def main():
    files = all_manifests()
    print("[e6b] manifests:", len(files))
    rules = build_rules()
    rules_by_dir = {}
    for r in rules:
        for d in r.dirs:
            rules_by_dir.setdefault(d, []).append(r)

    digests = []
    per_file = []
    for run in (1, 2):
        t0 = time.time()
        h = hashlib.sha256()
        cur = {}
        decisions = 0
        for fp in files:
            rel = os.path.relpath(fp, BENCH).replace("\\", "/").split("/")
            pdir = rel[1] if len(rel) > 1 else ""
            docs = load_docs(fp)
            for r in rules_by_dir.get(pdir, []):
                v = r.check(docs, fp)
                key = fp + "|" + r.id
                cur[key] = v
                h.update(key.encode() + b"=" + str(v).encode() + b";")
                decisions += 1
        per_file.append(cur)
        digests.append(h.hexdigest())
        print("[e6b] run%d digest %s decisions %d time %.1fs"
              % (run, h.hexdigest()[:16], decisions, time.time() - t0))

    mismatches = [k for k in set(per_file[0]) | set(per_file[1])
                  if per_file[0].get(k) != per_file[1].get(k)]
    res = {
        "manifests": len(files),
        "decisions": len(per_file[0]),
        "runs": digests,
        "two_run_identical": digests[0] == digests[1],
        "mismatches": len(mismatches),
        "mismatch_examples": mismatches[:20],
    }
    json.dump(res, open(os.path.join(OUT, "e6b_full_determinism.json"), "w",
                        encoding="utf-8"), indent=1)
    print("[e6b] two_run_identical:", res["two_run_identical"],
          "mismatches:", res["mismatches"])


if __name__ == "__main__":
    main()
