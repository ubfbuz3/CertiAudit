"""E24 — audit-log-maxage semantic-gap sensitivity analysis.

The independent re-adjudication (E13) found that the compiled rule
`cp_audit_maxage` checks only flag *presence* (a presence-only
under-approximation): `--audit-log-maxage=15` is accepted as compliant even
though the control text requires "set to 30 or as appropriate".

This experiment quantifies the pre/post sensitivity of tightening the
predicate to the value-aware semantics the independent annotator used:
  absent flag                -> INSUFFICIENT_EVIDENCE ("as appropriate" undecidable)
  present, value < 30        -> VIOLATING
  present, value >= 30       -> COMPLIANT
  present, non-integer value -> INSUFFICIENT_EVIDENCE

Protocol:
  1. Re-adjudicate every (cp_audit_maxage, file) pair the oracle adjudicated.
  2. Report the verdict-transition matrix (V/C/IE -> V/C/IE).
  3. Recompute the global metrics (recall, envelope) under the tightened rule.
  4. Re-run both negative sets (dev 99 + held-out 224) under the tightened
     predicate to confirm FPR is unchanged.
The original presence-only results are retained in the paper as the primary
numbers; this analysis is reported as a bounded sensitivity study.
"""
import os
import sys
import json
import glob
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

sys.path.insert(0, HERE)
# Independent, value-aware implementation written from the control text
# (the same predicate E13's annotator used; NOT the oracle's predicate).
from e13_independent import p_cp_audit_maxage, docs_of  # noqa: E402


def short(fp):
    i = fp.find("eom26-benchmark/manifest/")
    return fp[i:] if i >= 0 else fp.replace("\\", "/")


def is_negative(fp):
    return "negative" in fp or "heldout" in fp or "negative_set" in fp


def main():
    # ---- 1. collect oracle verdicts for cp_audit_maxage -------------------
    pairs = []
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        if r.get("rule") == "cp_audit_maxage":
            pairs.append((short(r["file"]), r["verdict"], r["file"]))
    print("[e24] oracle adjudicated %d cp_audit_maxage pairs" % len(pairs))
    pre = Counter(v for _, v, _ in pairs)
    print("[e24] pre  distribution:", dict(pre))

    # ---- 2. re-adjudicate with the value-aware predicate ------------------
    transitions = Counter()
    post = Counter()
    flips = []
    for sfp, pre_v, full in pairs:
        post_v = p_cp_audit_maxage(full)
        post[post_v] += 1
        transitions[(pre_v, post_v)] += 1
        if pre_v != post_v:
            flips.append({"file": sfp, "pre": pre_v, "post": post_v})
    print("[e24] post distribution:", dict(post))
    print("[e24] transitions:")
    for (a, b), n in sorted(transitions.items()):
        print("   %s -> %s : %d" % (a, b, n))
    for f in flips:
        print("   FLIP:", f)

    # ---- 3. impact on global metrics --------------------------------------
    # Verdicts: recall counts VIOLATING pairs; envelope = adjudicated pairs.
    n_v_pre = pre.get("VIOLATING", 0)
    n_v_post = post.get("VIOLATING", 0)
    print("[e24] maxage violating pairs: pre=%d post=%d" % (n_v_pre, n_v_post))
    # Global oracle rule-verdicts: 1307 total (941 V / 209 C / 157 IE).
    base = {"VIOLATING": 941, "COMPLIANT": 209, "INSUFFICIENT_EVIDENCE": 157}
    post_rule = dict(base)
    for f in flips:
        post_rule[f["pre"]] -= 1
        post_rule[f["post"]] += 1
    print("[e24] rule-verdict totals pre :", base, sum(base.values()))
    print("[e24] rule-verdict totals post:", post_rule, sum(post_rule.values()))

    # ---- 4. negative-set sensitivity --------------------------------------
    neg_dirs = [
        os.path.join(ROOT, "results", "negative_set"),
        os.path.join(ROOT, "results", "negative_set_heldout"),
    ]
    neg_files = []
    for d in neg_dirs:
        neg_files += [p for p in glob.glob(os.path.join(d, "**", "*.yaml"), recursive=True)]
        neg_files += [p for p in glob.glob(os.path.join(d, "**", "*.yml"), recursive=True)]
    print("[e24] negative manifests scanned: %d" % len(neg_files))
    neg_post = Counter()
    for p in neg_files:
        neg_post[p_cp_audit_maxage(p)] += 1
    print("[e24] negative verdicts under tightened predicate:", dict(neg_post))

    out = {
        "rule": "cp_audit_maxage",
        "gap": "presence-only compilation under-approximates "
               "'set to 30 or as appropriate'",
        "tightened_semantics": {
            "absent": "INSUFFICIENT_EVIDENCE",
            "value<30": "VIOLATING",
            "value>=30": "COMPLIANT",
            "non_integer": "INSUFFICIENT_EVIDENCE",
        },
        "pairs_adjudicated": len(pairs),
        "pre_distribution": dict(pre),
        "post_distribution": dict(post),
        "transitions": {"%s->%s" % (a, b): n for (a, b), n in transitions.items()},
        "flips": flips,
        "rule_verdict_totals_pre": base,
        "rule_verdict_totals_post": post_rule,
        "negatives_scanned": len(neg_files),
        "negatives_post_distribution": dict(neg_post),
    }
    with open(os.path.join(OUT, "e24_maxage_sensitivity.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("[e24] wrote e24_maxage_sensitivity.json")


if __name__ == "__main__":
    main()
