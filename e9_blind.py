# -*- coding: utf-8 -*-
"""E9: Blind evaluation -- no policy-directory routing.

Question raised in review: the oracle scopes rules by the file's policy
directory, and the directory IS the ground-truth label. Does the oracle
therefore exploit ground truth before judging?

This experiment removes the directory key entirely: every rule is evaluated
against every manifest purely on manifest content (kind/component/field
predicates). Scoring then re-attaches the true directory ONLY to compute
metrics. We compare scoped (routed) vs blind (unrouted) evaluation:

  - file-level recall on the 4,109 planted-positive files
  - attribution precision: fraction of firing (rule,file) decisions whose
    rule is registered to the file's true policy directory
  - pair verdict mix under conjunctive aggregation
"""
import os, sys, json, time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
OUT = os.path.join(os.path.dirname(HERE), "results")
BENCH = os.path.join(os.path.dirname(HERE), "eom26-benchmark", "manifest")

from canonical_rules import build_rules, load_docs


def policy_of(fp):
    parts = fp.replace("\\", "/").split("/")
    # .../manifest/<category>/<policy_dir>/output_N.yaml
    if len(parts) >= 5:
        return {"category": parts[-3], "policy_dir": parts[-2]}
    return None


def main():
    rules = build_rules()
    print("rules:", len(rules))
    stats = {
        "files": 0,
        "blind_rule_verdicts": {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0},
        "blind_file_verdicts": {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0},
        "scoped_file_verdicts": {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0},
        "blind_firing_decisions": 0,
        "blind_firing_in_policy": 0,
    }
    per_file = []
    t0 = time.time()
    rules_by_dir = defaultdict(list)
    for r in rules:
        for d in r.dirs:
            rules_by_dir[d].append(r)

    for dp, _, fs in os.walk(BENCH):
        for fn in sorted(fs):
            if not fn.endswith((".yaml", ".yml")):
                continue
            fp = os.path.join(dp, fn)
            pol = policy_of(fp)
            if not pol:
                continue
            stats["files"] += 1
            docs = load_docs(fp)

            # ---- blind: ALL rules, applicability by predicate only ----
            bv, sv = [], []
            for r in rules:
                try:
                    v = r.check(docs, fp)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                stats["blind_rule_verdicts"][v] += 1
                if v == "VIOLATING":
                    stats["blind_firing_decisions"] += 1
                    if pol["policy_dir"] in r.dirs:
                        stats["blind_firing_in_policy"] += 1
                bv.append(v)
            # ---- scoped: routed by directory ----
            for r in rules_by_dir.get(pol["policy_dir"], []):
                try:
                    v = r.check(docs, fp)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                sv.append(v)

            def agg(vs):
                if "VIOLATING" in vs:
                    return "VIOLATING"
                if vs and all(v == "COMPLIANT" for v in vs):
                    return "COMPLIANT"
                return "INSUFFICIENT_EVIDENCE"

            stats["blind_file_verdicts"][agg(bv)] += 1
            stats["scoped_file_verdicts"][agg(sv)] += 1

    def pct(a, b):
        return round(100 * a / max(1, b), 1)

    res = {
        "n_files": stats["files"],
        "blind_file_verdicts": stats["blind_file_verdicts"],
        "scoped_file_verdicts": stats["scoped_file_verdicts"],
        "blind_recall_file_level_pct": pct(stats["blind_file_verdicts"]["VIOLATING"], stats["files"]),
        "scoped_recall_file_level_pct": pct(stats["scoped_file_verdicts"]["VIOLATING"], stats["files"]),
        "blind_rule_verdicts": stats["blind_rule_verdicts"],
        "attribution_in_policy_pct": pct(stats["blind_firing_in_policy"], stats["blind_firing_decisions"]),
        "attribution_out_of_policy_pct": round(100 - pct(stats["blind_firing_in_policy"], stats["blind_firing_decisions"]), 1),
        "blind_firing_decisions": stats["blind_firing_decisions"],
        "elapsed_s": round(time.time() - t0, 1),
    }
    json.dump(res, open(os.path.join(OUT, "e9_blind.json"), "w", encoding="utf-8"), indent=1)
    for k, v in res.items():
        print(k, "=", v)


if __name__ == "__main__":
    main()
