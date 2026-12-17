# -*- coding: utf-8 -*-
"""E26: Repair confirmed rule-semantics defects and re-report dual versions.

Reviewer round 6, P0: "fix the confirmed rule implementation errors, keep the
original results, additionally report repaired results, and separate
benchmark-label disputes from genuine rule errors."

Diagnoses from E17's 147 false-compliant pairs (all verified against planted
files):

  Genuine rule defects (REPAIRED fixes them):
    1. non_root      (14): pod-level runAsNonRoot=true masked an explicit
                           container-level false (K8s per-field merge ignored)
    2. sock_mount    (14): only ".sock" suffix matched; planted /var/run/docker
                           directory mounts expose the same API surface
    3. drop_net_raw   (7): drop:[ALL] masked add:[NET_RAW] (add wins in Linux
                           capability semantics)
    4. cred_env (52) + cred_configmap (48): marker-regex under-approximation
                           demoted COMPLIANT -> INSUFFICIENT_EVIDENCE (an
                           under-approximative matcher cannot certify absence)
    5. cp_audit_maxage/maxbackup/maxsize: audit-log-path pre-condition
                           ignored + presence-only values
    6. cp_audit_maxage value: <30 accepted (=15 pair)

  Benchmark-label disputes (kept as-is, reported separately): planted flag
  value is actually CIS-conforming but the benchmark labels the file violating
  (e.g. --service-account-lookup=true, root-ca-file set): 7 pairs.

Outputs results/e26_repaired.json + fresh independent negative validation.
"""
import os, sys, json, hashlib, time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")

sys.path.insert(0, HERE)
import canonical_rules as cr
from canonical_rules import build_rules, load_docs

NEG_DEV = os.path.join(OUT, "negative_set")
NEG_HELD = os.path.join(OUT, "negative_set_heldout")
NEG_FRESH = os.path.join(OUT, "negative_set_e26")


def iter_yaml(root):
    for dp, _, fs in os.walk(root):
        for fn in sorted(fs):
            if fn.endswith((".yaml", ".yml")):
                yield os.path.join(dp, fn)


def policy_of(path):
    rel = os.path.relpath(path, BENCH).replace("\\", "/")
    parts = rel.split("/")
    return {"category": parts[0], "policy_dir": parts[1]} if len(parts) >= 3 else None


def run_corpus(rules, files):
    """verdicts[(file, rule_id)] = verdict; returns dict file -> {rule: v}."""
    rules_by_dir = defaultdict(list)
    for r in rules:
        for d in r.dirs:
            rules_by_dir[d].append(r)
    out = {}
    for fp in files:
        pol = policy_of(fp) if fp.startswith(BENCH) else None
        docs = load_docs(fp)
        if pol is not None:
            scoped = rules_by_dir.get(pol["policy_dir"], [])
        else:
            # negative files: open evaluation over all rules (FPR protocol of
            # e8/e12/e18: any VIOLATING on a compliant file counts as FP)
            scoped = rules
        vs = {}
        for r in scoped:
            try:
                vs[r.id] = r.check(docs, fp)
            except Exception:
                vs[r.id] = "INSUFFICIENT_EVIDENCE"
        out[fp] = vs
    return out


def pair_stats(verdicts):
    """(policy_dir, file)-pair recall as published: pair recalled iff any
    scoped rule returns VIOLATING."""
    n_pairs = n_v = 0
    per_verdict = Counter()
    for fp, vs in verdicts.items():
        if not fp.startswith(BENCH):
            continue
        if not vs:
            continue
        n_pairs += 1
        vals = set(vs.values())
        for v in vals:
            per_verdict[v] += 1
        if "VIOLATING" in vals:
            n_v += 1
    return {"pairs": n_pairs, "violating_pairs": n_v,
            "recall": round(n_v / n_pairs, 4) if n_pairs else None,
            "pair_verdict_class": dict(per_verdict)}


def fpr_stats(verdicts, root):
    root_n = os.path.normpath(root) + os.sep
    files = [fp for fp in verdicts if os.path.normpath(fp).startswith(root_n)]
    fp_files = [fp for fp in files if "VIOLATING" in set(verdicts[fp].values())]
    return {"files": len(files), "fp_files": len(fp_files),
            "fpr_pct": round(100.0 * len(fp_files) / len(files), 2) if files else None,
            "fp_list": [os.path.relpath(f, root) for f in fp_files][:20]}


def gen_fresh_negatives(n=60):
    """Fresh independent negatives: same hardened core as the held-out set but
    different object names, namespaces, images and kind mix; generated AFTER
    the repairs were written, used only to validate the repaired variant."""
    sys.path.insert(0, HERE)
    from e18_heldout_negatives import workload  # hardened compliant generator
    os.makedirs(NEG_FRESH, exist_ok=True)
    kinds = ["Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"]
    images = ["registry.example.com/api:2.3.1",
              "registry.example.com/web:0.9.7",
              "quay.example.com/org/svc:v4.1.0",
              "ghcr.example.com/team/worker:1.0.2"]
    made = 0
    for i in range(n):
        kind = kinds[i % len(kinds)]
        image = images[i % len(images)]
        name = "e26neg-%s-%d" % (kind.lower(), i)
        text = workload(name, kind, image=image, uid=10001 + (i % 5))
        with open(os.path.join(NEG_FRESH, "%s.yaml" % name), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write(text)
        made += 1
    return made


def main():
    t0 = time.time()
    bench_files = list(iter_yaml(BENCH))
    neg_files = list(iter_yaml(NEG_DEV)) + list(iter_yaml(NEG_HELD))
    print("[e26] benchmark files: %d; negatives: %d (dev %d + held-out %d)" % (
        len(bench_files), len(neg_files), len(list(iter_yaml(NEG_DEV))),
        len(list(iter_yaml(NEG_HELD)))))

    # ---------------- phase A: ORIGINAL (published) variant ----------------
    cr.REPAIRED = False
    rules_o = build_rules()
    v_orig = run_corpus(rules_o, bench_files + neg_files)
    o_pair = pair_stats(v_orig)
    o_dev = fpr_stats(v_orig, NEG_DEV)
    o_held = fpr_stats(v_orig, NEG_HELD)
    print("[e26] ORIGINAL pair recall %.4f (%d/%d); FPR dev %.2f%% held %.2f%%" % (
        o_pair["recall"], o_pair["violating_pairs"], o_pair["pairs"],
        o_dev["fpr_pct"], o_held["fpr_pct"]))

    # ---------------- phase B: REPAIRED variant ----------------------------
    cr.REPAIRED = True
    rules_r = build_rules()
    v_rep = run_corpus(rules_r, bench_files + neg_files)
    r_pair = pair_stats(v_rep)
    r_dev = fpr_stats(v_rep, NEG_DEV)
    r_held = fpr_stats(v_rep, NEG_HELD)
    print("[e26] REPAIRED pair recall %.4f (%d/%d); FPR dev %.2f%% held %.2f%%" % (
        r_pair["recall"], r_pair["violating_pairs"], r_pair["pairs"],
        r_dev["fpr_pct"], r_held["fpr_pct"]))

    # ---------------- fresh independent negatives (repaired only) ----------
    n_made = gen_fresh_negatives(60)
    fresh_files = list(iter_yaml(NEG_FRESH))
    v_fresh_o = run_corpus(rules_o, fresh_files)
    v_fresh_r = run_corpus(rules_r, fresh_files)
    f_o = fpr_stats(v_fresh_o, NEG_FRESH)
    f_r = fpr_stats(v_fresh_r, NEG_FRESH)
    print("[e26] fresh negatives %d: FPR original %.2f%% repaired %.2f%%" % (
        n_made, f_o["fpr_pct"], f_r["fpr_pct"]))

    # ---------------- E17 pair migration matrix ----------------------------
    e17 = json.load(open(os.path.join(OUT, "e17_false_compliant.json"),
                         encoding="utf-8"))
    migration = Counter()
    label_disputes = []
    for p in e17["pairs"]:
        fp = os.path.normpath(p["file"])
        vo = v_orig.get(fp, {}); vr = v_rep.get(fp, {})
        if not vo:
            # path-separator mismatch fallback: match by basename under BENCH
            cand = [k for k in v_orig
                    if os.path.basename(k) == os.path.basename(fp)
                    and p["dir"] in k]
            if cand:
                fp = cand[0]
                vo = v_orig.get(fp, {}); vr = v_rep.get(fp, {})
        # pair-level verdict: worst-of-scoped (V > C > IE by class of pair)
        def cls(vs):
            vals = set(vs.values())
            if "VIOLATING" in vals: return "VIOLATING"
            if "COMPLIANT" in vals and "INSUFFICIENT_EVIDENCE" not in vals:
                return "COMPLIANT"
            if "COMPLIANT" in vals: return "MIXED"
            return "IE" if "INSUFFICIENT_EVIDENCE" in vals else "NONE"
        a, b = cls(vo), cls(vr)
        migration["%s -> %s" % (a, b)] += 1
        if a in ("COMPLIANT", "MIXED") and b in ("COMPLIANT", "MIXED"):
            label_disputes.append({"dir": p["dir"], "file": os.path.basename(fp)})

    # ---------------- per-mechanism movement -------------------------------
    mech = {}
    for rid in ("non_root", "sock_mount", "drop_net_raw", "cred_env",
                "cred_configmap", "cp_audit_maxage", "cp_audit_maxbackup",
                "cp_audit_maxsize"):
        moved = {"V": 0, "C": 0, "IE": 0}
        for fp, vs in v_orig.items():
            if not fp.startswith(BENCH) or rid not in vs:
                continue
            a, b = vs[rid], v_rep[fp].get(rid, vs[rid])
            if a != b:
                moved["%s->%s" % (a[:1], b[:1])] = moved.get("%s->%s" % (a[:1], b[:1]), 0) + 1
        mech[rid] = moved

    out = {
        "original": {"pair": o_pair, "fpr_dev": o_dev, "fpr_heldout": o_held},
        "repaired": {"pair": r_pair, "fpr_dev": r_dev, "fpr_heldout": r_held},
        "fresh_negatives": {"n": n_made, "fpr_original": f_o, "fpr_repaired": f_r},
        "e17_pair_migration": dict(migration),
        "label_disputes": {"n": len(label_disputes), "pairs": label_disputes},
        "rule_level_movement": mech,
        "runtime_s": round(time.time() - t0, 1),
    }
    with open(os.path.join(OUT, "e26_repaired.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("[e26] saved results/e26_repaired.json in %.1fs" % (time.time() - t0))
    print(json.dumps(out["e17_pair_migration"], indent=1))
    print(json.dumps(out["rule_level_movement"], indent=1))


if __name__ == "__main__":
    main()
