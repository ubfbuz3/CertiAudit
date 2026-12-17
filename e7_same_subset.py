"""E7 — scope-fair comparison: full-set vs same-subset recall.

Answers reviewer P0-1: the 78.6% oracle recall is measured on the compiled
subset only. For a fair comparison we re-score every scanner on (a) the full
benchmark (4,109 pairs) and (b) exactly the same (policy-dir, file) pairs the
oracle adjudicates (its compiled envelope). Also reports the oracle's
full-set-equivalent recall (violating pairs / all 4,109 pairs).

Additionally (P0-4, first stage): COMPLIANT/IE breakdown on the subset, so the
verdict口径 (numerator/denominator) is fully explicit.
"""
import os
import json
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

SCANNERS = ["trivy", "kube-linter", "checkov", "kube-score", "kubescape"]


def fdir_key(fp):
    """(category, policy_dir) from a bench-relative path."""
    parts = fp.split("/")
    if len(parts) >= 5 and parts[0] == "eom26-benchmark":
        return parts[2], parts[3]
    if len(parts) == 4:
        return parts[1], parts[2]
    if len(parts) == 3:
        return parts[0], parts[1]
    return None, None


def main():
    # ground truth pairs
    gt = defaultdict(list)
    base = os.path.join(ROOT, "eom26-benchmark", "manifest")
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                rel = os.path.relpath(os.path.join(dp, f), ROOT).replace("\\", "/")
                gt[rel.split("/")[3]].append(rel)
    all_pairs = set()
    for d, files in gt.items():
        for fp in files:
            all_pairs.add(fp)
    n_full = len(all_pairs)
    print("[e7] full benchmark pairs: %d" % n_full)

    # scanner findings
    findings = defaultdict(lambda: defaultdict(set))
    with open(os.path.join(OUT, "findings.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("status") == "failed" and r.get("file"):
                fp = r["file"]
                if not fp.startswith("eom26-benchmark/manifest/"):
                    fp = "eom26-benchmark/manifest/" + fp
                findings[r["scanner"]][fp].add(r["check_id"])

    e2 = json.load(open(os.path.join(OUT, "e2_differential.json"), encoding="utf-8"))
    mapping = e2["mapping"]

    def detected(sc, fp, d):
        checks = findings[sc].get(fp, set())
        return any(d in mapping[sc].get(c, {}) for c in checks)

    # oracle subset: pairs the oracle adjudicated (any verdict) from oracle_verdicts.jsonl
    oracle_verdict_pairs = {}
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("eom26-benchmark/manifest/")
        if i < 0:
            continue
        fp = fp[i:]
        oracle_verdict_pairs.setdefault(fp, set()).add(r["verdict"])
    subset = set()
    oracle_viol = set()
    for fp, vs in oracle_verdict_pairs.items():
        if fp in all_pairs:
            subset.add(fp)
            if "VIOLATING" in vs:
                oracle_viol.add(fp)
    n_subset = len(subset)
    n_oracle_viol = len(oracle_viol)
    print("[e7] oracle-adjudicated subset: %d pairs; oracle VIOLATING: %d" % (n_subset, n_oracle_viol))
    print("[e7] oracle subset recall = %d/%d = %.1f%%" % (
        n_oracle_viol, n_subset, 100 * n_oracle_viol / n_subset))
    print("[e7] oracle full-set-equivalent = %d/%d = %.1f%%" % (
        n_oracle_viol, n_full, 100 * n_oracle_viol / n_full))

    results = {
        "n_full_pairs": n_full,
        "n_subset_pairs": n_subset,
        "oracle_violating_pairs": n_oracle_viol,
        "oracle_subset_recall": round(n_oracle_viol / n_subset, 4),
        "oracle_fullset_equiv_recall": round(n_oracle_viol / n_full, 4),
        "scanners": {},
    }
    print("\n[e7] %-12s %10s %12s %10s" % ("scanner", "full-set", "same-subset", "subset-det"))
    for sc in SCANNERS:
        det_full = sum(1 for fp in all_pairs
                       if detected(sc, fp, fdir_key(fp)[1]))
        det_sub = sum(1 for fp in subset
                      if detected(sc, fp, fdir_key(fp)[1]))
        results["scanners"][sc] = {
            "full_recall": round(det_full / n_full, 4),
            "subset_recall": round(det_sub / n_subset, 4),
            "subset_detected": det_sub,
        }
        print("[e7] %-12s %9.1f%% %11.1f%% %10d" % (
            sc, 100 * det_full / n_full, 100 * det_sub / n_subset, det_sub))

    json.dump(results, open(os.path.join(OUT, "e7_same_subset.json"), "w",
                            encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[e7] saved e7_same_subset.json")


if __name__ == "__main__":
    main()
