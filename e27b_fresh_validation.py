# -*- coding: utf-8 -*-
"""E27b: Fresh-sample cross-implementation validation (round 7, P1).

Reviewer round 7: the 97.5% agreement in E27 was measured on the same 120
pairs that were used to debug the independent adjudicator (18 coverage gaps
fixed between the 80.8% first run and the reported number), which limits
independence. Plan A: freeze the adjudicator exactly as-is, sample a
DISJOINT fresh set of 120 violating (rule, file) pairs that E27 never
touched, and report agreement on the unseen sample.

Protocol identical to E27 (same INDEP predicates, same oracle, same corpus),
with two changes:
  1. seed differs (20261217), and
  2. every pair appearing in e27_manual_review.json records is excluded.
"""
import os, sys, json, random
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
CORPUS = os.path.join(ROOT, "external-corpus", "corpus")

sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from canonical_rules import build_rules, load_docs  # noqa
import e27_manual_review as e27  # frozen independent predicates + helpers


def kappa(cm):
    n = sum(cm[g][p] for g in cm for p in cm[g])
    if not n:
        return None
    po = sum(cm[g][g] for g in cm if g in cm[g]) / n
    marg_g = {g: sum(cm[g].values()) for g in cm}
    marg_p = defaultdict(int)
    for g in cm:
        for p, k in cm[g].items():
            marg_p[p] += k
    pe = sum(marg_g.get(c, 0) * marg_p.get(c, 0)
             for c in set(marg_g) | set(marg_p)) / (n * n)
    return round((po - pe) / (1 - pe), 3) if pe < 1 else None


def main():
    random.seed(20261217)
    rules = [r for r in build_rules()
             if r.category in ("validation", "isolation", "confidential")]
    corpus_files = sorted(os.listdir(CORPUS))
    print("[e27b] corpus files: %d; scoped rules: %d" % (
        len(corpus_files), len(rules)))

    # pairs already consumed by E27 (must be excluded)
    e27rec = json.load(open(os.path.join(OUT, "e27_manual_review.json"),
                            encoding="utf-8"))
    used = {(rec["rule"], rec["file"]) for rec in e27rec["records"]}
    print("[e27b] E27 consumed pairs (excluded): %d" % len(used))

    viol_pairs = defaultdict(list)
    n_eval = 0
    for f in corpus_files:
        fp = os.path.join(CORPUS, f)
        docs = load_docs(fp)
        if not docs:
            continue
        n_eval += 1
        for r in rules:
            try:
                if r.check(docs, fp) == "VIOLATING":
                    viol_pairs[r.id].append(f)
            except Exception:
                pass
    total_v = sum(len(v) for v in viol_pairs.values())
    print("[e27b] oracle VIOLATING pairs: %d over %d rules" % (
        total_v, len(viol_pairs)))

    # stratified sample, disjoint from E27
    sample = []
    n_rules_sampled = 0
    for rid in sorted(viol_pairs, key=lambda k: -len(viol_pairs[k])):
        fresh = [f for f in viol_pairs[rid] if (rid, f) not in used]
        if not fresh:
            continue
        n_rules_sampled += 1
        k = min(25, max(4, len(fresh))) if len(fresh) >= 4 else len(fresh)
        sample += [(rid, f) for f in random.sample(fresh, k)]
    random.shuffle(sample)
    print("[e27b] fresh sampled pairs: %d across %d rules" % (
        len(sample), n_rules_sampled))

    cm = defaultdict(Counter)
    records = []
    for rid, f in sample:
        oracle_v = "VIOLATING"
        fn = e27.INDEP.get(rid)
        if fn is None:
            continue
        indep_v = fn(os.path.join(CORPUS, f))
        cm[oracle_v][indep_v] += 1
        records.append({"rule": rid, "file": f, "oracle": oracle_v,
                        "independent": indep_v})
    agree = sum(cm[o][o] for o in cm)
    n = sum(sum(c.values()) for c in cm.values())
    agr = round(100.0 * agree / n, 1) if n else None
    out = {
        "protocol": "frozen-adjudicator fresh-sample cross-implementation "
                    "validation (disjoint from E27)",
        "seed": 20261217,
        "n_corpus": len(corpus_files), "n_evaluable": n_eval,
        "n_e27_pairs_excluded": len(used),
        "n_oracle_violating_pairs": total_v,
        "n_sampled": n,
        "rules_sampled": sorted({rec["rule"] for rec in records}),
        "agreement_pct": agr,
        "cohens_kappa": kappa(cm),
        "confusion": {o: dict(c) for o, c in cm.items()},
        "disagreements": [r for r in records
                          if r["independent"] != r["oracle"]],
        "records": records,
    }
    with open(os.path.join(OUT, "e27b_fresh_validation.json"), "w",
              encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in out.items() if k != "records"},
                     indent=1))


if __name__ == "__main__":
    main()
