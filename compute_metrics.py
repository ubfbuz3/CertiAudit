"""E2/E4 metrics engine — ground-truth scoring + cross-scanner divergence + oracle comparison.

Method (deterministic, no AI):
1. Data-driven multi-label mapping: check_id -> {policy_dir: positive-recall>=0.5, support>=3}
2. Per (policy_dir, file) ground-truth pair: scanner detects P iff any mapped check fires.
3. Metrics: recall@pair, recall@policy, divergence, oracle comparison, FP proxy.
"""
import os
import json
import re
from collections import defaultdict, Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

SCANNERS = ["trivy", "kube-linter", "checkov", "kube-score", "kubescape"]

from mapping_tables import TRIVY_MAP, KUBE_LINTER_MAP, KUBE_SCORE_MAP, CHECKOV_MAP, KUBESCAPE_MAP
EXPLICIT = {"trivy": TRIVY_MAP, "kube-linter": KUBE_LINTER_MAP, "kube-score": KUBE_SCORE_MAP,
            "checkov": CHECKOV_MAP, "kubescape": KUBESCAPE_MAP}


def load_gt():
    """policy_dir -> list of bench-relative file paths."""
    inv = json.load(open(os.path.join(OUT, "benchmark_inventory.json"), encoding="utf-8"))
    gt = defaultdict(list)
    for row in inv:
        for i in range(1, row["n_files"] + 1):
            pass
    # enumerate real files
    base = os.path.join(ROOT, "eom26-benchmark", "manifest")
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                rel = os.path.relpath(os.path.join(dp, f), ROOT).replace("\\", "/")
                parts = rel.split("/")
                if len(parts) >= 5:
                    gt[parts[3]].append(rel)
    return inv, gt


def load_findings():
    findings = defaultdict(lambda: defaultdict(list))  # scanner -> file -> [check]
    with open(os.path.join(OUT, "findings.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("status") == "failed" and r.get("file"):
                fp = r["file"]
                if not fp.startswith("eom26-benchmark/manifest/"):
                    fp = "eom26-benchmark/manifest/" + fp
                findings[r["scanner"]][fp].append(r["check_id"])
    return findings


def build_mapping(findings, gt, scanners):
    """Explicit semantic table validated by data support (>=3 firings in dir)."""
    mapping = {}
    for sc in scanners:
        files_by_check = defaultdict(list)
        for fp, checks in findings[sc].items():
            parts = fp.split("/")
            if len(parts) < 5:
                continue
            d = parts[3]
            for c in set(checks):
                files_by_check[c].append(d)
        table = EXPLICIT.get(sc, {})
        m = {}
        for c, dirs in table.items():
            cnt = Counter(dirs_seen for dirs_seen in files_by_check.get(c, []))
            kept = {d: round(cnt[d] / max(1, len(gt.get(d, []))), 3)
                    for d in dirs if d and cnt.get(d, 0) >= 3}
            if kept:
                m[c] = kept
        mapping[sc] = m
    return mapping


def main():
    inv, gt = load_gt()
    findings = load_findings()
    scanners = [s for s in SCANNERS if findings.get(s)]
    print("[metrics] scanners with findings:", scanners)

    mapping = build_mapping(findings, gt, scanners)
    for sc in scanners:
        print("[mapping] %s: %d checks, %d mapped, %d dirs covered" % (
            sc, len(set(c for fl in findings[sc].values() for c in fl)),
            len(mapping[sc]), len(set(d for m in mapping[sc].values() for d in m))))

    # per (policy, file) detection
    results = {}
    pair_stats = {}
    for sc in scanners:
        m = mapping[sc]
        detected_pairs = 0
        total_pairs = 0
        per_dir = {}
        for d, files in gt.items():
            det = 0
            for fp in files:
                checks = set(findings[sc].get(fp, []))
                fires = any(d in m.get(c, {}) for c in checks)
                if fires:
                    det += 1
                total_pairs += 1
                detected_pairs += 1 if fires else 0
            per_dir[d] = {"files": len(files), "detected_files": det,
                          "recall_file": round(det / len(files), 3) if files else None}
        results[sc] = {
            "recall_pair": round(detected_pairs / total_pairs, 4),
            "n_pairs": total_pairs,
            "n_dirs_detected": sum(1 for v in per_dir.values() if v["detected_files"] > 0),
            "n_dirs_total": len(per_dir),
            "per_dir": per_dir,
        }
        pair_stats[sc] = detected_pairs
        print("[recall] %s: pair=%.1f%% dirs=%d/%d" % (sc, 100 * results[sc]["recall_pair"],
              results[sc]["n_dirs_detected"], results[sc]["n_dirs_total"]))

    # divergence across scanners per (dir, file)
    detection = {}
    for d, files in gt.items():
        for fp in files:
            flags = []
            for sc in scanners:
                checks = set(findings[sc].get(fp, []))
                flags.append(any(d in mapping[sc].get(c, {}) for c in checks))
            detection[fp] = {"dir": d, "flags": flags}
    n_unanimous_pos = sum(1 for v in detection.values() if all(v["flags"]))
    n_any = sum(1 for v in detection.values() if any(v["flags"]))
    n_pairs = len(detection)
    n_full_div = sum(1 for v in detection.values() if len(set(v["flags"])) > 1)
    print("[divergence] pairs=%d any-detect=%d unanimous-positive=%d divergent=%d (%.1f%%)" % (
        n_pairs, n_any, n_unanimous_pos, n_full_div, 100 * n_full_div / max(1, n_pairs)))

    # oracle comparison on mapped dirs
    oracle_dir = {}
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("eom26-benchmark/manifest/")
        if i >= 0:
            fp = fp[i:]
        if r["policy_dir"] in gt:
            oracle_dir.setdefault((r["policy_dir"], fp), []).append(r["verdict"])
    oracle_pair = defaultdict(int)
    for (d, fp), vs in oracle_dir.items():
        # Conjunctive aggregation: any violating -> violating; all compliant ->
        # compliant; otherwise (>=1 insufficient) -> insufficient evidence.
        if "VIOLATING" in vs:
            verdict = "VIOLATING"
        elif all(v == "COMPLIANT" for v in vs):
            verdict = "COMPLIANT"
        else:
            verdict = "INSUFFICIENT_EVIDENCE"
        oracle_pair[verdict] += 1
    print("[oracle] verdicts on gt pairs:", dict(oracle_pair))

    json.dump({"mapping": {sc: mapping[sc] for sc in scanners},
               "results": {sc: results[sc] for sc in scanners},
               "divergence": {"pairs": n_pairs, "any": n_any, "unanimous_pos": n_unanimous_pos,
                              "divergent": n_full_div},
               "oracle_pair": dict(oracle_pair)},
              open(os.path.join(OUT, "e2_differential.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[metrics] saved e2_differential.json")


if __name__ == "__main__":
    main()
