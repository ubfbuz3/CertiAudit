"""E25 — subset-fairness and generalizability experiments.

Reviewer P0: "the comparison subset is determined by CertiAudit's own
supported policy space, which may introduce a selection advantage."

Three sub-experiments:

E25a  Per-category recall + macro/micro aggregation.
      Categories = top-level benchmark families (path component). For each
      tool: full-set recall per category, plus macro-average (unweighted
      mean over categories) vs micro-average (pooled). The oracle reports
      both its full-set-equivalent recall and its envelope-conditional
      recall per category.

E25b  All-tools-common policy subset.
      The strongest selection-fairness check: restrict the comparison to
      policy directories that EVERY tool (5 scanners + oracle) has at least
      one mapped check / scoped rule for. Any selection advantage from the
      oracle choosing its own subset vanishes on this intersection.

E25c  Trivy full-output mode (--include-non-failures).
      Addresses "scanners cannot provide pass records". With pass records
      enabled we measure (i) whether violation detection changes at all,
      and (ii) what fraction of the oracle's expected controls per file
      trivy emits ANY record for --- i.e. a scanner report can be enriched
      with pass entries but still carries no scope-completeness guarantee:
      it never states which expected controls it did not evaluate.
"""
import os
import sys
import json
from collections import defaultdict, Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
SCANNERS = ["trivy", "kube-linter", "checkov", "kube-score", "kubescape"]


def fdir_key(fp):
    parts = fp.split("/")
    if len(parts) >= 5 and parts[0] == "eom26-benchmark":
        return parts[2], parts[3]
    if len(parts) == 4:
        return parts[1], parts[2]
    if len(parts) == 3:
        return parts[0], parts[1]
    return None, None


def main():
    # ------------------------------------------------------------------ ground truth
    all_pairs = set()
    base = os.path.join(ROOT, "eom26-benchmark", "manifest")
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                rel = os.path.relpath(os.path.join(dp, f), ROOT).replace("\\", "/")
                all_pairs.add(rel)
    n_full = len(all_pairs)
    print("[e25] full benchmark pairs: %d" % n_full)

    # ------------------------------------------------------------------ scanner findings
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

    def supported_dirs(sc):
        dirs = set()
        for c, m in mapping[sc].items():
            dirs.update(m.keys())
        return dirs

    # ------------------------------------------------------------------ oracle envelope
    oracle_pairs = {}
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("eom26-benchmark/manifest/")
        if i < 0:
            continue
        fp = fp[i:]
        oracle_pairs.setdefault(fp, set()).add(r["verdict"])
    subset = {fp for fp in oracle_pairs if fp in all_pairs}
    oracle_viol = {fp for fp, vs in oracle_pairs.items()
                   if fp in all_pairs and "VIOLATING" in vs}
    print("[e25] oracle envelope: %d pairs, violating %d" % (len(subset), len(oracle_viol)))

    # ------------------------------------------------------------------ E25a per-category
    categories = defaultdict(set)
    for fp in all_pairs:
        cat, _ = fdir_key(fp)
        if cat:
            categories[cat].add(fp)
    print("[e25] categories: %d" % len(categories))

    def recall_for(tool, pool):
        if tool == "oracle":
            # full-set-equivalent: oracle violating pairs inside the pool
            det = sum(1 for fp in pool if fp in oracle_viol)
            return det, len(pool)
        det = sum(1 for fp in pool if detected(tool, fp, fdir_key(fp)[1]))
        return det, len(pool)

    e25a = {}
    print("\n[e25a] %-12s %6s %8s %8s %8s" % ("tool", "micro", "macro", "cats>0", "median"))
    for tool in SCANNERS + ["oracle"]:
        per = {}
        for cat, files in categories.items():
            det, n = recall_for(tool, files)
            per[cat] = {"detected": det, "pairs": n,
                        "recall": round(det / n, 4) if n else None}
        micro_d = sum(v["detected"] for v in per.values())
        micro_n = sum(v["pairs"] for v in per.values())
        recs = [v["recall"] for v in per.values() if v["recall"] is not None]
        macro = sum(recs) / len(recs) if recs else 0.0
        cats_pos = sum(1 for r in recs if r > 0)
        srt = sorted(recs)
        median = srt[len(srt) // 2] if srt else 0.0
        e25a[tool] = {"per_category": per,
                      "micro_recall": round(micro_d / micro_n, 4),
                      "macro_recall": round(macro, 4),
                      "categories_with_detection": cats_pos,
                      "median_category_recall": round(median, 4)}
        print("[e25a] %-12s %5.1f%% %7.1f%% %8d %8.1f%%" % (
            tool, 100 * micro_d / micro_n, 100 * macro, cats_pos, 100 * median))

    # oracle envelope-conditional recall per category
    env_per = {}
    for cat, files in categories.items():
        pool = files & subset
        if not pool:
            continue
        det = sum(1 for fp in pool if fp in oracle_viol)
        env_per[cat] = {"detected": det, "pairs": len(pool),
                        "recall": round(det / len(pool), 4)}
    macro_env = (sum(v["recall"] for v in env_per.values()) / len(env_per)) if env_per else 0
    print("[e25a] oracle envelope-conditional: micro %.1f%% macro %.1f%% (%d cats)" % (
        100 * sum(v["detected"] for v in env_per.values()) / sum(v["pairs"] for v in env_per.values()),
        100 * macro_env, len(env_per)))

    # ------------------------------------------------------------------ E25b common subset
    sup = {sc: supported_dirs(sc) for sc in SCANNERS}
    oracle_dirs = {fdir_key(fp)[1] for fp in subset}
    common = set.intersection(sup[SCANNERS[0]], *[sup[s] for s in SCANNERS[1:]]) | set()
    common = {d for d in sup[SCANNERS[0]] if all(d in sup[s] for s in SCANNERS[1:])}
    common_all6 = {d for d in common if d in oracle_dirs}
    print("\n[e25b] scanner-common dirs (5 tools): %d; +oracle: %d" % (len(common), len(common_all6)))

    common_files = {fp for fp in all_pairs if fdir_key(fp)[1] in common_all6}
    print("[e25b] pairs in all-6 common dirs: %d" % len(common_files))

    e25b = {"dirs_5tools": sorted(common), "dirs_all6": sorted(common_all6),
            "pairs_all6": len(common_files), "tools": {}}
    print("[e25b] %-12s %10s %8s" % ("tool", "detected", "recall"))
    for tool in SCANNERS + ["oracle"]:
        det, n = recall_for(tool, common_files)
        e25b["tools"][tool] = {"detected": det, "pairs": n,
                               "recall": round(det / n, 4) if n else None}
        print("[e25b] %-12s %10d %7.1f%%" % (tool, det, 100 * det / n if n else 0))

    # envelope-conditional on the common subset too
    pool = common_files & subset
    det = sum(1 for fp in pool if fp in oracle_viol)
    e25b["oracle_envelope_conditional"] = {
        "detected": det, "pairs": len(pool),
        "recall": round(det / len(pool), 4) if pool else None}
    print("[e25b] oracle envelope-conditional on common dirs: %d/%d = %.1f%%" % (
        det, len(pool), 100 * det / len(pool) if pool else 0))

    # ------------------------------------------------------------------ save parts a+b
    out = {"n_full_pairs": n_full, "n_envelope": len(subset),
           "e25a_per_category": e25a, "e25a_oracle_envelope_conditional": env_per,
           "e25a_oracle_envelope_macro": round(macro_env, 4),
           "e25b_common_subset": e25b}
    with open(os.path.join(OUT, "e25_fairness.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("\n[e25] saved e25_fairness.json (E25c trivy full-mode handled separately)")


if __name__ == "__main__":
    main()
