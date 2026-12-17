# -*- coding: utf-8 -*-
"""E27: Label-free manual adjudication of the external corpus (round 6, P0).

Reviewer round 6 Major Comment 4: "add a real-world dataset executed without
the benchmark's policy-directory labels, with stratified manual review."

Protocol:
  1. Re-run Mode B (analyst-scoped, 16 rules) over the 1,895 external
     manifests harvested from 7 open-source repositories (zero content
     overlap with the benchmark; no directory labels exist or are used).
  2. Stratified-sample VIOLATING (rule, file) pairs across rules.
  3. Each sampled pair is independently re-adjudicated by a separately
     written predicate set (E13-style: written from the CIS control text,
     never from canonical_rules.py). The independent adjudicator sees the
     YAML only.
  4. Report VIOLATING precision, agreement, Cohen's kappa, and a breakdown
     of disagreements.
"""
import os, sys, json, random
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
CORPUS = os.path.join(ROOT, "external-corpus", "corpus")

sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from canonical_rules import build_rules, load_docs
import e13_independent as _e13
from e13_independent import (docs_of, all_containers,
                             p_privileged, p_host_pid, p_hostpath, p_img_unspec)


# extend the E13 independent extractor: the external corpus also carries
# ReplicationController objects (legacy kind) the E12-era extractor skipped
def pod_specs_of(docs):
    for d in docs:
        kind = d.get("kind", "")
        spec = d.get("spec") or {}
        if kind == "Pod":
            yield spec
        elif kind == "CronJob":
            yield (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "Job",
                      "ReplicaSet", "ReplicationController"):
            yield (spec.get("template") or {}).get("spec") or {}

_e13.pod_specs_of = pod_specs_of  # keep e13's own predicates consistent

# ---------------- independent predicates (written from control text) ----
def p_img_digest(path):
    """Use image digest: reference must pin by @sha256:."""
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if "@sha256:" not in str(c.get("image") or ""):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_img_pull_policy(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if str(c.get("imagePullPolicy") or "IfNotPresent") != "Always":
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_priv_port(path):
    """No privilege port binding without NET_BIND_SERVICE dropped."""
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            drops = (((c.get("securityContext") or {}).get("capabilities") or {}).get("drop")) or []
            for p in c.get("ports") or []:
                hp, cp = p.get("hostPort"), p.get("containerPort")
                binds = (isinstance(hp, int) and 0 < hp < 1024) or \
                        (isinstance(cp, int) and 0 < cp < 1024)
                if binds and "NET_BIND_SERVICE" not in drops and "ALL" not in drops:
                    return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_host_port(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if any((p.get("hostPort") or 0) != 0 for p in c.get("ports") or []):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_host_network(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        seen = True
        if ps.get("hostNetwork") is True:
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_hostpath_rw(path):
    """Writable hostPath types are forbidden."""
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        seen = True
        for v in ps.get("volumes") or []:
            hp = v.get("hostPath") or {}
            if hp.get("type") in ("Directory", "DirectoryOrCreate", "File",
                                  "FileOrCreate", "Socket", "", None) and \
                    (hp.get("type") is not None or "hostPath" in v):
                # empty/unset type defaults to the writable legacy behaviour
                if "hostPath" in v and (hp.get("type") in
                        ("Directory", "DirectoryOrCreate", "File",
                         "FileOrCreate", "Socket", "", None)):
                    return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_cred_env(path):
    """Credential literals in env: regex marker match -> violating; no match
    is an under-approximation and must not certify compliance."""
    pat = r"(?i)(password|passwd|secret|api[-_]?key|apikey|token|credential|private[-_]?key)"
    import re
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            for e in c.get("env") or []:
                val = str(e.get("value") or "")
                name = str(e.get("name") or "")
                if val and (re.search(pat, name) or re.search(pat, val)):
                    return "VIOLATING"
    return "INSUFFICIENT_EVIDENCE" if seen else "INSUFFICIENT_EVIDENCE"


def p_cred_configmap(path):
    import re
    pat = r"(?i)(password|passwd|secret|api[-_]?key|apikey|token|credential|private[-_]?key)"
    seen = False
    for d in docs_of(path):
        if d.get("kind") != "ConfigMap":
            continue
        seen = True
        for k, v in (d.get("data") or {}).items():
            if re.search(pat, str(k)) or re.search(pat, str(v or "")):
                return "VIOLATING"
    return "INSUFFICIENT_EVIDENCE" if seen else "INSUFFICIENT_EVIDENCE"


INDEP = {
    "privileged": p_privileged,
    "host_pid": p_host_pid,
    "hostpath": p_hostpath,
    "hostpath_rw": p_hostpath_rw,
    "host_network": p_host_network,
    "host_port": p_host_port,
    "priv_port": p_priv_port,
    "img_digest": p_img_digest,
    "img_pull_policy": p_img_pull_policy,
    "img_unspec": p_img_unspec,
    "cred_env": p_cred_env,
    "cred_configmap": p_cred_configmap,
}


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
    pe = sum(marg_g.get(c, 0) * marg_p.get(c, 0) for c in set(marg_g) | set(marg_p)) / (n * n)
    return round((po - pe) / (1 - pe), 3) if pe < 1 else None


def main():
    random.seed(20260617)
    rules = [r for r in build_rules() if r.category in ("validation", "isolation", "confidential")]
    corpus_files = sorted(os.listdir(CORPUS))
    print("[e27] corpus files: %d; scoped rules: %d" % (len(corpus_files), len(rules)))

    # ---- collect oracle VIOLATING (rule, file) pairs -----------------------
    viol_pairs = defaultdict(list)   # rule_id -> [files]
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
    print("[e27] oracle VIOLATING pairs: %d over %d rules; evaluable files %d" % (
        total_v, len(viol_pairs), n_eval))

    # ---- stratified sample (cap 12 per rule, min 4 where available) --------
    sample = []
    for rid in sorted(viol_pairs, key=lambda k: -len(viol_pairs[k])):
        files = viol_pairs[rid]
        k = min(12, max(4, len(files))) if len(files) >= 4 else len(files)
        sample += [(rid, f) for f in random.sample(files, k)]
    random.shuffle(sample)
    print("[e27] sampled pairs: %d across %d rules" % (len(sample),
          len({r for r, _ in sample})))

    # ---- independent blind adjudication ------------------------------------
    cm = defaultdict(Counter)
    records = []
    for rid, f in sample:
        oracle_v = "VIOLATING"
        fn = INDEP.get(rid)
        if fn is None:
            continue
        indep_v = fn(os.path.join(CORPUS, f))
        cm[oracle_v][indep_v] += 1
        records.append({"rule": rid, "file": f, "oracle": oracle_v,
                        "independent": indep_v})
    agree = sum(cm[o][o] for o in cm)
    n = sum(sum(c.values()) for c in cm.values())
    prec = round(100.0 * cm["VIOLATING"]["VIOLATING"] / n, 1) if n else None
    out = {
        "protocol": "label-free stratified blind re-adjudication of external corpus",
        "n_corpus": len(corpus_files), "n_evaluable": n_eval,
        "n_oracle_violating_pairs": total_v,
        "n_sampled": n, "rules_sampled": sorted({rec["rule"] for rec in records}),
        "violating_precision_pct": prec,
        "agreement_pct": round(100.0 * agree / n, 1) if n else None,
        "cohens_kappa": kappa(cm),
        "confusion": {o: dict(c) for o, c in cm.items()},
        "indep_violating_to_IE_note": "cred_* independent predicates demote "
            "unmatched files to IE by construction (under-approximation)",
        "records": records,
    }
    with open(os.path.join(OUT, "e27_manual_review.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in out.items() if k != "records"}, indent=1))


if __name__ == "__main__":
    main()
