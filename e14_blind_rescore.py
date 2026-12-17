# -*- coding: utf-8 -*-
"""E14: Blind-mode rescoring -- target-pair recall under identical criteria.

Review round 3, issue 1: the 70.0% blind file-level rate and the 22.7%
routed pair recall use different yardsticks (any-rule hit vs planted-policy
hit). This experiment rescors the blind run with the SAME criterion:

  Hit(p, f) = 1[ exists r in R_p : v_blind(r, f) = VIOLATING ]

where R_p is the rule set registered to the pair's true policy directory.
Because blind mode evaluates every rule on every file, R_p verdicts are a
subset of the recorded blind verdicts -- no re-run of scoped logic needed.

Reported per method: any-hit rate, target-pair recall, same-subset recall.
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
    if len(parts) >= 5:
        return parts[-2]
    return None


def main():
    rules = build_rules()
    rules_by_dir = defaultdict(list)
    for r in rules:
        for d in r.dirs:
            rules_by_dir[d].append(r)

    # per-pair state: a pair is (policy_dir, file)
    pair_any_hit = set()       # pairs where ANY rule fired V (blind)
    pair_target_hit = set()    # pairs where a rule in R_p fired V (blind)
    n_pairs = 0
    n_files_any = 0
    t0 = time.time()

    firing = []  # (rule_id, policy_dir) for attribution stats
    for dp, _, fs in os.walk(BENCH):
        for fn in sorted(fs):
            if not fn.endswith((".yaml", ".yml")):
                continue
            fp = os.path.join(dp, fn)
            pol = policy_of(fp)
            if not pol:
                continue
            docs = load_docs(fp)
            n_pairs += 1
            pair = fp.replace("\\", "/")
            fired_any = False
            fired_target = False
            for r in rules:
                try:
                    v = r.check(docs, fp)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                if v == "VIOLATING":
                    firing.append((r.id, pol))
                    fired_any = True
                    if pol in r.dirs:
                        fired_target = True
            if fired_any:
                n_files_any += 1
                pair_any_hit.add(pair)
            if fired_target:
                pair_target_hit.add(pair)

    # envelope dirs = dirs with >=1 registered rule
    envelope_dirs = {d for d in rules_by_dir if rules_by_dir[d]}
    n_envelope_pairs = sum(1 for dp, _, fs in os.walk(BENCH) for fn in fs
                           if fn.endswith((".yaml", ".yml"))
                           and policy_of(os.path.join(dp, fn)) in envelope_dirs)
    n_out_pairs = n_pairs - n_envelope_pairs

    res = {
        "n_pairs": n_pairs,
        "n_envelope_pairs": n_envelope_pairs,
        "n_out_of_scope_pairs": n_out_pairs,
        "blind_any_hit_files": n_files_any,
        "blind_any_hit_pct": round(100 * n_files_any / n_pairs, 1),
        "blind_target_pair_hits": len(pair_target_hit),
        "blind_target_pair_recall_pct": round(100 * len(pair_target_hit) / n_pairs, 1),
        "blind_target_pair_recall_subset_pct": round(100 * len(pair_target_hit) / n_envelope_pairs, 1),
        "routed_pair_recall_subset_pct": 80.6,
        "blind_firing_decisions": len(firing),
        "elapsed_s": round(time.time() - t0, 1),
    }
    json.dump(res, open(os.path.join(OUT, "e14_blind_rescore.json"), "w", encoding="utf-8"), indent=1)
    for k, v in res.items():
        print(k, "=", v)


if __name__ == "__main__":
    main()
