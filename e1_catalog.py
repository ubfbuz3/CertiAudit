"""E1 — rule catalog & compilability classification.

Aggregates per-scanner rule counts, maps them to benchmark policy dirs,
classifies our canonical rules by verdict scope (static / cross-resource /
cluster-context), and measures the compilable fraction of the policy space.
"""
import os
import sys
import json
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from canonical_rules import build_rules
from mapping_tables import TRIVY_MAP, KUBE_LINTER_MAP, KUBE_SCORE_MAP, CHECKOV_MAP

OUT = os.path.join(ROOT, "results")


def main():
    rules = build_rules()
    inv = json.load(open(os.path.join(OUT, "benchmark_inventory.json"), encoding="utf-8"))
    all_dirs = set(r["policy_dir"] for r in inv)
    gt_files = sum(r["n_files"] for r in inv)

    # canonical rule classification
    scope_counts = defaultdict(int)
    for r in rules:
        scope_counts[r.scope] += 1
    oracle_dirs = set(d for r in rules for d in r.dirs if d in all_dirs)
    oracle_rules = len(rules)

    # scanner catalogs
    e2 = json.load(open(os.path.join(OUT, "e2_differential.json"), encoding="utf-8"))
    scanner_stats = {}
    for sc, mapping in e2["mapping"].items():
        covered = set(d for m in mapping.values() for d in m)
        scanner_stats[sc] = {
            "checks_seen": len(set(c for fl in e2["results"][sc]["per_dir"] for c in [])) or None,
            "mapped_checks": len(mapping),
            "covered_dirs": len(covered),
            "uncovered_dirs": len(all_dirs - covered),
        }
    for sc, n in [("trivy", len(TRIVY_MAP)), ("kube-linter", len(KUBE_LINTER_MAP)),
                  ("kube-score", len(KUBE_SCORE_MAP)), ("checkov", len(CHECKOV_MAP))]:
        scanner_stats.setdefault(sc, {"mapped_checks": 0, "covered_dirs": 0,
                                      "uncovered_dirs": len(all_dirs)})["catalog_entries"] = n

    # decide the verdict-type decomposition of the 230 benchmark policies
    # static: covered by our canonical rules; IE-scoped: rules exist but
    #         insufficient evidence on some files; uncovered: no compiled rule.
    res = {
        "benchmark": {"policy_dirs": len(all_dirs), "files": gt_files},
        "canonical_rules": {"total": oracle_rules, "scopes": dict(scope_counts),
                            "mapped_dirs": len(oracle_dirs),
                            "mapped_dir_fraction": round(len(oracle_dirs) / len(all_dirs), 3)},
        "rule_verdicts_total": sum(scope_counts.values()),
        "scanners": scanner_stats,
    }
    json.dump(res, open(os.path.join(OUT, "e1_rule_catalog.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print(json.dumps(res, indent=1)[:1500])


if __name__ == "__main__":
    main()
