# -*- coding: utf-8 -*-
"""E19: statistical analysis (review round 3, E6).

- McNemar exact tests, oracle vs each scanner on the same adjudicated subset
- Holm correction across the 5 scanner comparisons
- Paired bootstrap CI for the recall difference
- Policy-level cluster bootstrap (accounts for within-directory correlation)
- Wilson 95% CIs for FPRs
- Macro recall (per-policy mean of per-dir recall)
- Cohen's kappa CI for the E13 independent annotation
"""
import os, sys, json, math, random
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

random.seed(42)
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


def mcnemar_exact(b, c):
    """Exact two-sided McNemar via binomial test on min(b,c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n * 2
    return min(1.0, p)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d * 100, (c + m) / d * 100)


def holm(pvals):
    """Returns adjusted p-values (Holm step-down)."""
    m = len(pvals)
    idx = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    prev = 0.0
    for rank, i in enumerate(idx):
        a = min(1.0, (m - rank) * pvals[i])
        a = max(a, prev)
        adj[i] = a
        prev = a
    return adj


def main():
    # ---- load data (same as e7) ----
    gt = defaultdict(list)
    base = os.path.join(ROOT, "eom26-benchmark", "manifest")
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                rel = os.path.relpath(os.path.join(dp, f), ROOT).replace("\\", "/")
                gt[rel.split("/")[3]].append(rel)
    all_pairs = {fp for files in gt.values() for fp in files}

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

    oracle_verdict_pairs = {}
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("eom26-benchmark/manifest/")
        if i < 0:
            continue
        oracle_verdict_pairs.setdefault(fp[i:], set()).add(r["verdict"])
    subset = {fp for fp in oracle_verdict_pairs if fp in all_pairs}
    oracle_viol = {fp for fp in subset if "VIOLATING" in oracle_verdict_pairs[fp]}
    n = len(subset)

    res = {"n_subset": n, "n_oracle_viol": len(oracle_viol), "mcnemar": {}, "bootstrap": {},
           "cluster_bootstrap": {}, "macro_recall": {}, "fpr_wilson": {}}

    # ---- McNemar + Holm ----
    raw_p = {}
    tables = {}
    for sc in SCANNERS:
        sc_det = {fp for fp in subset if detected(sc, fp, fdir_key(fp)[1])}
        b = len(oracle_viol - sc_det)
        c = len(sc_det - oracle_viol)
        p = mcnemar_exact(b, c)
        raw_p[sc] = p
        tables[sc] = {"oracle_only": b, "scanner_only": c, "both": len(oracle_viol & sc_det),
                      "neither": n - len(oracle_viol | sc_det)}
        print("[e19] %-12s b=%4d c=%4d McNemar p=%.3g" % (sc, b, c, p))
    adj = holm([raw_p[s] for s in SCANNERS])
    for sc, a in zip(SCANNERS, adj):
        res["mcnemar"][sc] = {"table": tables[sc], "p_raw": raw_p[sc], "p_holm": a}

    # ---- paired bootstrap on recall difference (pair-level) ----
    subset_list = sorted(subset)
    B = 10000
    for sc in SCANNERS:
        det = {fp for fp in subset if detected(sc, fp, fdir_key(fp)[1])}
        diffs = []
        for _ in range(B):
            sample = [random.choice(subset_list) for _ in range(n)]
            od = sum(1 for fp in sample if fp in oracle_viol) / n
            sd = sum(1 for fp in sample if fp in det) / n
            diffs.append(od - sd)
        diffs.sort()
        lo, hi = diffs[int(0.025 * B)], diffs[int(0.975 * B)]
        res["bootstrap"][sc] = {"delta": round(len(oracle_viol) / n - len(det) / n, 4),
                                "ci95": [round(lo, 4), round(hi, 4)]}
        print("[e19] bootstrap %-12s delta=%.3f CI=[%.3f, %.3f]" % (sc, res["bootstrap"][sc]["delta"], lo, hi))

    # ---- policy-level cluster bootstrap ----
    dirs = sorted({fdir_key(fp)[1] for fp in subset})
    dir_pairs = defaultdict(list)
    for fp in subset:
        dir_pairs[fdir_key(fp)[1]].append(fp)
    for sc in SCANNERS:
        det = {fp for fp in subset if detected(sc, fp, fdir_key(fp)[1])}
        diffs = []
        for _ in range(B):
            sample_dirs = [random.choice(dirs) for _ in range(len(dirs))]
            od_all, sd_all = [], []
            for d in sample_dirs:
                fps = dir_pairs[d]
                od_all.append(sum(1 for fp in fps if fp in oracle_viol) / len(fps))
                sd_all.append(sum(1 for fp in fps if fp in det) / len(fps))
            diffs.append(sum(od_all) / len(od_all) - sum(sd_all) / len(sd_all))
        diffs.sort()
        lo, hi = diffs[int(0.025 * B)], diffs[int(0.975 * B)]
        res["cluster_bootstrap"][sc] = {"ci95": [round(lo, 4), round(hi, 4)]}
        print("[e19] cluster  %-12s CI=[%.3f, %.3f]" % (sc, lo, hi))

    # ---- macro recall ----
    def macro(detset):
        vals = []
        for d, fps in sorted(dir_pairs.items()):
            vals.append(sum(1 for fp in fps if fp in detset) / len(fps))
        return sum(vals) / len(vals)
    res["macro_recall"]["oracle"] = round(macro(oracle_viol), 4)
    print("[e19] macro recall oracle = %.3f" % res["macro_recall"]["oracle"])
    for sc in SCANNERS:
        det = {fp for fp in subset if detected(sc, fp, fdir_key(fp)[1])}
        res["macro_recall"][sc] = round(macro(det), 4)
        print("[e19] macro recall %-12s = %.3f" % (sc, res["macro_recall"][sc]))

    # ---- Wilson CIs for FPR ----
    e18 = json.load(open(os.path.join(OUT, "e18_heldout.json"), encoding="utf-8"))
    lo, hi = wilson(e18["fp_files"], e18["n_heldout"])
    res["fpr_wilson"]["oracle_heldout"] = {"k": e18["fp_files"], "n": e18["n_heldout"],
                                           "ci95": [round(lo, 2), round(hi, 2)]}
    lo, hi = wilson(0, e18["n_heldout"])
    res["fpr_wilson"]["oracle_heldout_excl_conflict"] = {"k": 0, "n": e18["n_heldout"],
                                                         "ci95": [round(lo, 2), round(hi, 2)]}
    e12 = json.load(open(os.path.join(OUT, "e12_negative_expanded.json"), encoding="utf-8"))
    lo, hi = wilson(e12["fp_files"], e12["n_negatives"])
    res["fpr_wilson"]["oracle_dev99"] = {"k": e12["fp_files"], "n": e12["n_negatives"],
                                         "ci95": [round(lo, 2), round(hi, 2)]}
    # scanners on the same corpus (if e18b finished)
    e18b_p = os.path.join(OUT, "e18b_scanners.json")
    if os.path.exists(e18b_p):
        e18b = json.load(open(e18b_p, encoding="utf-8"))
        for sc, info in e18b.items():
            if isinstance(info, dict) and "flagged_files" in info:
                lo, hi = wilson(info["flagged_files"], e18b["n_corpus"])
                res["fpr_wilson"][sc] = {"k": info["flagged_files"], "n": e18b["n_corpus"],
                                         "ci95": [round(lo, 2), round(hi, 2)]}

    # ---- kappa CI for E13 ----
    e13p = os.path.join(OUT, "e13_independent_annotation.json")
    if os.path.exists(e13p):
        e13 = json.load(open(e13p, encoding="utf-8"))
        # reconstruct pooled pair list from per_control confusion dicts
        pool = []
        for ctrl, info in e13.get("per_control", {}).items():
            conf = info.get("confusion", {})
            for o, ds in conf.items():
                for ind, cnt in ds.items():
                    for _ in range(int(cnt)):
                        pool.append((o, ind))
        def kappa(pairs):
            po = sum(1 for a, b in pairs if a == b) / len(pairs)
            from collections import Counter
            co, ci = Counter(a for a, b in pairs), Counter(b for a, b in pairs)
            labs = set(co) | set(ci)
            pe = sum((co[l] / len(pairs)) * (ci[l] / len(pairs)) for l in labs)
            return (po - pe) / (1 - pe) if pe < 1 else 0.0
        point = kappa(pool)
        boots = []
        for _ in range(B):
            s = [random.choice(pool) for _ in range(len(pool))]
            try:
                boots.append(kappa(s))
            except ZeroDivisionError:
                pass
        boots.sort()
        res["kappa_e13"] = {"point": round(point, 3),
                            "ci95": [round(boots[int(0.025 * B)], 3), round(boots[int(0.975 * B)], 3)]}
        print("[e19] kappa(E13) = %.3f CI=[%.3f, %.3f]" % (res["kappa_e13"]["point"],
                                                           *res["kappa_e13"]["ci95"]))

    json.dump(res, open(os.path.join(OUT, "e19_statistics.json"), "w", encoding="utf-8"), indent=1)
    print("[e19] saved e19_statistics.json")


if __name__ == "__main__":
    main()
