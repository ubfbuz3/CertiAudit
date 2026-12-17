# -*- coding: utf-8 -*-
"""E30: Policy-cluster paired permutation test (round 6, P1).

Reviewer round 6 Major Comment 1: "add policy-directory-clustered bootstrap
confidence intervals or a paired permutation test; the tiny sample-level
McNemar p-values alone have limited persuasive power."

E19 already carries a policy-cluster bootstrap. This experiment adds the
other requested test: a cluster-level paired permutation test on the
McNemar statistic. Unit of exchange = the policy directory: under the null
(detection-direction exchangeability) the sign of every discordant pair's
contribution flips together for all pairs of a directory, preserving the
within-directory correlation. B = 10,000 permutations, two-sided p on the
standardized difference, Holm adjustment across the five scanners.
"""
import os, sys, json, math, random
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

SCANNERS = ["trivy", "checkov", "kubescape", "kube_score", "kube_linter"]


def holm(pvals):
    m = len(pvals)
    idx = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    prev = 0.0
    for rank, i in enumerate(idx):
        p = min(1.0, pvals[i] * (m - rank))
        prev = max(prev, p)
        adj[i] = prev
    return adj


def main():
    random.seed(20260617)
    gt = defaultdict(list)
    base = os.path.join(ROOT, "eom26-benchmark", "manifest")
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                rel = os.path.relpath(os.path.join(dp, f), ROOT).replace("\\", "/")
                gt[rel.split("/")[3]].append(rel)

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

    oracle_pairs = {}
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("eom26-benchmark/manifest/")
        if i < 0:
            continue
        oracle_pairs.setdefault(fp[i:], set()).add(r["verdict"])

    pair_dir = {}
    for d, files in gt.items():
        for fp in files:
            pair_dir[fp] = d
    subset = [fp for fp in oracle_pairs if fp in pair_dir]
    print("[e30] subset pairs: %d in %d policy directories" % (
        len(subset), len({pair_dir[fp] for fp in subset})))

    B = 10000
    res = {"B": B, "unit": "policy directory", "tests": {}}
    raw_ps = []
    for sc in SCANNERS:
        pd = pair_dir  # local alias; avoids shadowing
        b_pairs = [fp for fp in subset
                   if "VIOLATING" in oracle_pairs[fp]
                   and not any(pd[fp] in mapping[sc].get(c, {})
                               for c in findings[sc].get(fp, set()))]
        c_pairs = [fp for fp in subset
                   if "VIOLATING" not in oracle_pairs[fp]
                   and any(pd[fp] in mapping[sc].get(c, {})
                           for c in findings[sc].get(fp, set()))]
        # cluster the discordant pairs
        b_by_dir = defaultdict(int)
        c_by_dir = defaultdict(int)
        for fp in b_pairs:
            b_by_dir[pair_dir[fp]] += 1
        for fp in c_pairs:
            c_by_dir[pair_dir[fp]] += 1
        dirs = sorted(set(b_by_dir) | set(c_by_dir))
        b_obs = len(b_pairs)
        c_obs = len(c_pairs)
        diff = b_obs - c_obs
        sd = math.sqrt(b_obs + c_obs) if (b_obs + c_obs) else 1.0
        z_obs = diff / sd
        # cluster permutation: flip sign of whole directories
        ge = 0
        for _ in range(B):
            d2 = 0.0
            for dd in dirs:
                sign = 1.0 if random.random() < 0.5 else -1.0
                d2 += sign * (b_by_dir.get(dd, 0) - c_by_dir.get(dd, 0))
            if abs(d2) / sd >= abs(z_obs) - 1e-12:
                ge += 1
        p_perm = (ge + 1) / (B + 1)
        raw_ps.append(p_perm)
        res["tests"][sc] = {
            "b": b_obs, "c": c_obs, "n_dirs": len(dirs),
            "z_obs": round(z_obs, 2), "p_cluster_perm": p_perm,
            "note": "exact McNemar (e19) p=%.3g; cluster permutation respects "
                    "within-directory correlation" % res.get("x", 0) if False else None,
        }
        print("[e30] %-12s b=%4d c=%4d dirs=%3d z=%6.2f  p_cluster_perm=%.4g" % (
            sc, b_obs, c_obs, len(dirs), z_obs, p_perm))
    adj = holm(raw_ps)
    for i, sc in enumerate(SCANNERS):
        res["tests"][sc]["p_holm"] = adj[i]
        print("[e30] Holm-adjusted %-12s p=%.4g" % (sc, adj[i]))
    with open(os.path.join(OUT, "e30_cluster_permutation.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    print("[e30] saved results/e30_cluster_permutation.json")


if __name__ == "__main__":
    main()
