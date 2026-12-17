"""E11 - Component ablation study.

Reviewer demand: ablations isolating the contribution of each CertiAudit
component. Each configuration disables exactly one mechanism and is measured
on the SAME two instrument sets: the 4,109-manifest benchmark (file-level
verdicts under conjunctive aggregation) and the independently constructed
compliant negative set (file-level FPR).

Configurations:
  full            C1+C2+C3+C4 (scoped routing, semantic grounding,
                  three-valued adjudication, certificates)  [baseline]
  A1_minus_C2     semantic grounding disabled: pod-template unwrapping and
                  control-plane component grounding removed; rules see only
                  top-level Pod specs and match no control-plane components.
                  (C1 unchanged; adjudication unchanged.)
  A2_minus_C3_ben binary collapse, IE -> COMPLIANT (the pre-review bug):
                  silently converts indecision into a clean bill.
  A3_minus_C3_con binary collapse, IE -> VIOLATING: converts indecision into
                  conviction; recall is trivially inflated, FPR explodes.
  A4_minus_C4     directory routing removed for adjudication (blind
                  evaluation): folded in from E9 (content-only evaluation,
                  attribution collapses).

C4 (certificates) is ablated economically rather than computationally:
without a certificate the auditor cannot distinguish "checked and clean"
from "never checked"; the A2 false-assurance column quantifies exactly that
risk, and E5 quantifies its sampled-audit analogue.
"""
import os
import sys
import json
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
NEG = os.path.join(OUT, "negative_set")

sys.path.insert(0, HERE)
import canonical_rules as CR
from canonical_rules import build_rules, load_docs


def policy_dir_of(fp):
    return fp.replace("\\", "/").split("/")[-2]


def agg(vs):
    if "VIOLATING" in vs:
        return "VIOLATING"
    if vs and all(v == "COMPLIANT" for v in vs):
        return "COMPLIANT"
    return "INSUFFICIENT_EVIDENCE"


def run_dataset(dataset_dirs, scoped=True):
    """Evaluate all rules over a dataset; returns {file: [rule verdicts]}.
    scoped=True uses directory routing (C4 attribution); scoped=False is the
    blind open evaluation (every rule on every file)."""
    rules = build_rules()
    rules_by_dir = defaultdict(list)
    for r in rules:
        for d in r.dirs:
            rules_by_dir[d].append(r)
    out = {}
    for root in dataset_dirs:
        for dp, _, fs in os.walk(root):
            for fn in fs:
                if not fn.endswith(".yaml"):
                    continue
                fp = os.path.join(dp, fn)
                docs = load_docs(fp)
                chosen = rules_by_dir.get(policy_dir_of(fp), []) if scoped else rules
                vs = []
                for r in chosen:
                    try:
                        vs.append(r.check(docs, fp))
                    except Exception:
                        vs.append("INSUFFICIENT_EVIDENCE")
                out[fp.replace("\\", "/")] = vs
    return out


def disable_grounding():
    """A1: strip C2 semantic grounding at the engine level."""
    def pod_specs_flat(docs):
        for d in docs:
            if isinstance(d, dict) and d.get("kind") == "Pod":
                md = d.get("metadata") or {}
                yield "Pod", md.get("name", ""), md.get("namespace", ""), md, d.get("spec") or {}
    CR.pod_specs = pod_specs_flat

    class FlatComponentPods:
        def __init__(self, docs, components):
            self.hits = []
        @property
        def found(self):
            return False
    CR.ComponentPods = FlatComponentPods


def summarize(verdicts_by_file):
    dist = {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0}
    ie_hidden = 0  # files decided COMPLIANT that contain >=1 IE rule verdict
    for fp, vs in verdicts_by_file.items():
        a = agg(vs)
        dist[a] += 1
        if a == "COMPLIANT" and "INSUFFICIENT_EVIDENCE" in vs:
            ie_hidden += 1
    return dist, ie_hidden


def main():
    t0 = time.time()
    res = {"configs": {}, "notes": {}}

    # ---------- baseline (full) ----------
    bench_full = run_dataset([BENCH], scoped=True)
    neg_full = run_dataset([NEG], scoped=False)  # negatives: open evaluation as in E8
    dist_b, hidden_b = summarize(bench_full)
    dist_n, _ = summarize(neg_full)
    fpr_full = round(100 * dist_n["VIOLATING"] / max(1, len(neg_full)), 2)
    res["configs"]["full"] = {
        "bench_file_verdicts": dist_b, "bench_recall_file_pct": round(100 * dist_b["VIOLATING"] / max(1, len(bench_full)), 1),
        "neg_fpr_file_pct": fpr_full,
        "false_assurance_files": hidden_b,
    }
    print("[e11] full: bench=%s fpr=%.1f%% hidden-IE-in-compliant=%d"
          % (dist_b, fpr_full, hidden_b))

    # ---------- A2: IE -> COMPLIANT (binary, the pre-review bug) ----------
    a2 = {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0}
    for vs in bench_full.values():
        if "VIOLATING" in vs:
            a2["VIOLATING"] += 1
        else:
            a2["COMPLIANT"] += 1  # every IE silently passed
    res["configs"]["A2_minus_C3_ben_IE_to_Compliant"] = {
        "bench_file_verdicts": a2,
        "bench_recall_file_pct": round(100 * a2["VIOLATING"] / max(1, len(bench_full)), 1),
        "neg_fpr_file_pct": fpr_full,
        "false_assurance_files": a2["COMPLIANT"] - dist_b["COMPLIANT"],
    }
    print("[e11] A2 IE->C: compliant inflates %d -> %d" % (dist_b["COMPLIANT"], a2["COMPLIANT"]))

    # ---------- A2 decomposition: IE vs out-of-scope (review round 3) ----------
    # Four-category decomposition of the 4,109 planted pairs/files:
    #   violating (in envelope) / compliant (in envelope) /
    #   insufficient-evidence (in envelope) / out-of-scope (no scoped rule)
    rules0 = build_rules()
    scoped_dirs = set()
    for r in rules0:
        scoped_dirs.update(r.dirs)
    n_env_ie, n_env_c, n_env_v, n_oos = 0, 0, 0, 0
    for fp, vs in bench_full.items():
        in_env = policy_dir_of(fp) in scoped_dirs
        a = agg(vs)
        if not in_env:
            n_oos += 1
        elif a == "VIOLATING":
            n_env_v += 1
        elif a == "COMPLIANT":
            n_env_c += 1
        else:
            n_env_ie += 1
    res["decomposition"] = {
        "violating_in_envelope": n_env_v,
        "compliant_in_envelope": n_env_c,
        "insufficient_evidence_in_envelope": n_env_ie,
        "out_of_scope": n_oos,
        "total": n_env_v + n_env_c + n_env_ie + n_oos,
    }
    print("[e11] decomposition: V=%d C=%d IE=%d OOS=%d (total %d)"
          % (n_env_v, n_env_c, n_env_ie, n_oos, n_env_v + n_env_c + n_env_ie + n_oos))

    # A2a: IE -> COMPLIANT, envelope files only (out-of-scope stays unjudged)
    res["configs"]["A2a_IE_to_Compliant_envelope_only"] = {
        "bench_file_verdicts": {"VIOLATING": n_env_v, "COMPLIANT": n_env_c + n_env_ie,
                                "INSUFFICIENT_EVIDENCE": 0, "OUT_OF_SCOPE_UNJUDGED": n_oos},
        "false_clean_from_IE": n_env_ie,
        "false_clean_from_out_of_scope": 0,
    }
    # A2b: out-of-scope -> COMPLIANT (IE stays three-valued)
    res["configs"]["A2b_out_of_scope_to_Compliant"] = {
        "bench_file_verdicts": {"VIOLATING": n_env_v, "COMPLIANT": n_env_c + n_oos,
                                "INSUFFICIENT_EVIDENCE": n_env_ie},
        "false_clean_from_IE": 0,
        "false_clean_from_out_of_scope": n_oos,
    }

    # ---------- A3: IE -> VIOLATING (binary, conservative) ----------
    a3 = {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0}
    for vs in neg_full.values():
        if "VIOLATING" in vs or "INSUFFICIENT_EVIDENCE" in vs:
            a3["VIOLATING"] += 1
        else:
            a3["COMPLIANT"] += 1
    fpr_a3 = round(100 * a3["VIOLATING"] / max(1, len(neg_full)), 2)
    res["configs"]["A3_minus_C3_con_IE_to_Violating"] = {
        "bench_file_verdicts": {"VIOLATING": len(bench_full) - dist_b["COMPLIANT"],
                                "COMPLIANT": dist_b["COMPLIANT"], "INSUFFICIENT_EVIDENCE": 0},
        "bench_recall_file_pct": round(100 * (len(bench_full) - dist_b["COMPLIANT"]) / max(1, len(bench_full)), 1),
        "neg_fpr_file_pct": fpr_a3,
        "false_assurance_files": 0,
    }
    print("[e11] A3 IE->V: negatives FPR %.1f%% -> %.1f%%" % (fpr_full, fpr_a3))

    # ---------- A1: minus semantic grounding ----------
    disable_grounding()
    bench_a1 = run_dataset([BENCH], scoped=True)
    neg_a1 = run_dataset([NEG], scoped=False)
    dist_b1, hidden1 = summarize(bench_a1)
    dist_n1, _ = summarize(neg_a1)
    fpr_a1 = round(100 * dist_n1["VIOLATING"] / max(1, len(neg_a1)), 2)
    res["configs"]["A1_minus_C2_grounding"] = {
        "bench_file_verdicts": dist_b1,
        "bench_recall_file_pct": round(100 * dist_b1["VIOLATING"] / max(1, len(bench_a1)), 1),
        "neg_fpr_file_pct": fpr_a1,
        "false_assurance_files": hidden1,
    }
    print("[e11] A1 -C2: bench=%s fpr=%.1f%%" % (dist_b1, fpr_a1))

    # ---------- A4a: minus routing (from E9/E14) ----------
    e9 = json.load(open(os.path.join(OUT, "e9_blind.json"), encoding="utf-8"))
    e14 = json.load(open(os.path.join(OUT, "e14_blind_rescore.json"), encoding="utf-8"))
    res["configs"]["A4a_minus_routing"] = {
        "bench_file_verdicts": e9["blind_file_verdicts"],
        "bench_recall_file_pct": e9["blind_recall_file_level_pct"],
        "target_pair_recall_subset_pct": e14["blind_target_pair_recall_subset_pct"],
        "attribution_in_policy_pct": e9["attribution_in_policy_pct"],
        "folded_from": "e9_blind.json + e14_blind_rescore.json",
    }
    # ---------- A4b: minus certificates (no out-of-scope ledger) ----------
    # Routing and adjudication unchanged; what is lost is the record of WHAT
    # WAS NOT CHECKED. Quantified by E5's sampling experiment: a k-file
    # sample silently misses most out-of-envelope violations with no ledger;
    # the certificate reduces the false-assurance rate to its sampling floor.
    e5 = json.load(open(os.path.join(OUT, "e5_certificates.json"), encoding="utf-8"))
    res["configs"]["A4b_minus_certificate"] = {
        "bench_file_verdicts": dist_b,
        "bench_recall_file_pct": round(100 * dist_b["VIOLATING"] / max(1, len(bench_full)), 1),
        "false_assurance_at_k30_pct": e5["sampling"]["30"]["false_assurance_rate_pct"],
        "false_assurance_certified_pct": 0.0,
        "note": "adjudication identical to full; the loss is unverifiable scope, not verdicts",
    }
    res["elapsed_s"] = round(time.time() - t0, 1)
    json.dump(res, open(os.path.join(OUT, "e11_ablation.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[e11] saved e11_ablation.json (%.0fs)" % res["elapsed_s"])


if __name__ == "__main__":
    main()
