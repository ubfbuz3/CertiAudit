"""E6 — reproducibility/stability baseline.

1. Re-run trivy, kube-score, kube-linter, oracle twice on the same 300-file sample;
   measure verdict identity between runs.
2. NOTE (P8 audit fix): the earlier `oracle_deterministic_full` flag was a
   hard-coded placeholder; no full-benchmark comparison existed here. The
   sample-level oracle identity is now computed from the two digests below,
   and the full-benchmark two-pass check lives in e6b_full_determinism.py.
"""
import os
import sys
import json
import random
import hashlib
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import scanner_harness as H
from canonical_rules import build_rules, load_docs

BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
OUT = os.path.join(ROOT, "results")
random.seed(1234)


def sample_files(n=300):
    files = []
    for dp, _, fs in os.walk(BENCH):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                files.append(os.path.join(dp, f))
    return sorted(random.sample(files, min(n, len(files))))


def main():
    files = sample_files(300)
    print("[e6] sample size:", len(files))
    res = {"sample": 300, "runs": {}}

    # oracle twice
    rules = build_rules()
    rules_by_dir = {}
    for r in rules:
        for d in r.dirs:
            rules_by_dir.setdefault(d, []).append(r)
    for run in (1, 2):
        h = hashlib.sha256()
        for fp in files:
            pol = os.path.relpath(fp, BENCH).replace("\\", "/").split("/")
            docs = load_docs(fp)
            for r in rules_by_dir.get(pol[1], []):
                v = r.check(docs, fp)
                h.update(("%s|%s|%s;" % (fp, r.id, v)).encode())
            # also non-applicable: hash absence
        res["runs"].setdefault("oracle", []).append(h.hexdigest())
    res["oracle_deterministic_sample"] = (
        res["runs"]["oracle"][0] == res["runs"]["oracle"][1])
    print("[e6] oracle digest run1==run2:", res["oracle_deterministic_sample"],
          "(300-file sample; full benchmark: e6b_full_determinism.py)")

    # trivy twice on sample dir copy
    sdir = os.path.join(ROOT, "results", "raw", "e6_sample")
    os.makedirs(sdir, exist_ok=True)
    import shutil
    for fp in files:
        pol = os.path.relpath(fp, BENCH).replace("\\", "/").split("/")
        dst = os.path.join(sdir, pol[1] + "__" + os.path.basename(fp))
        shutil.copyfile(fp, dst)
    for run in (1, 2):
        out = os.path.join(OUT, "raw", "e6_trivy_%d.json" % run)
        H.scan_trivy(sdir, out)
        # verdict signature: per-file set of (check_id)
        t = json.load(open(out, encoding="utf-8"))
        sig = {}
        for r in t.get("Results") or []:
            fp = r.get("Target")
            ids = sorted(m.get("ID") for m in r.get("Misconfigurations") or [])
            sig[fp] = tuple(ids)
        h = hashlib.sha256(json.dumps(sig, sort_keys=True).encode()).hexdigest()
        res["runs"].setdefault("trivy", []).append(h)
        print("[e6] trivy run%d digest %s findings-files %d" % (run, h[:12], len(sig)))

    # kube-score twice
    for run in (1, 2):
        recs = H.scan_kube_score_perfile(files, workers=12)
        sig = {}
        for r in recs:
            sig.setdefault(r["file"], []).append((r["check_id"], r["grade"], r.get("msg", "")))
        h = hashlib.sha256(json.dumps({k: sorted(v) for k, v in sorted(sig.items())}, sort_keys=True).encode()).hexdigest()
        res["runs"].setdefault("kube-score", []).append(h)
        print("[e6] kube-score run%d digest %s" % (run, h[:12]))

    # kube-linter twice
    for run in (1, 2):
        out = os.path.join(OUT, "raw", "e6_linter_%d.json" % run)
        H.scan_kube_linter(sdir, out)
        d = json.load(open(out, encoding="utf-8"))
        sig = {}
        for rep in d.get("Reports") or []:
            fp = ((rep.get("Object") or {}).get("Metadata") or {}).get("FilePath")
            sig.setdefault(fp, []).append(rep.get("Check"))
        h = hashlib.sha256(json.dumps({k: sorted(v) for k, v in sorted(sig.items())}, sort_keys=True).encode()).hexdigest()
        res["runs"].setdefault("kube-linter", []).append(h)
        print("[e6] kube-linter run%d digest %s" % (run, h[:12]))

    res["reproducibility"] = {tool: (sig_list[0] == sig_list[1]) for tool, sig_list in res["runs"].items()}
    json.dump(res, open(os.path.join(OUT, "e6_stability.json"), "w", encoding="utf-8"), indent=1)
    print("[e6] reproducibility:", res["reproducibility"])


if __name__ == "__main__":
    main()
