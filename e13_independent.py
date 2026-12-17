"""E13 - Independent re-adjudication: annotation-consistency study.

Reviewer limitation: "no independently annotated test set". A full second
oracle is out of scope, but we can measure annotation consistency: an
independent re-implementation of 13 controls, written from the control
text (CIS intent + benchmark policy names), is compared against the oracle
on every benchmark file those controls scope.

Protocol:
- The 13 controls are stratified across all evidence families the oracle
  adjudicates: workload container fields, pod fields, service accounts,
  volumes, probes, resources, images, api-server flags, etcd flags, PSPs.
- Each independent predicate is implemented from the WRITTEN SPECIFICATION
  given in the table below; canonical_rules.py is NOT imported for judgment.
- Agreement per control + pooled 3-class Cohen's kappa.

Written specification (contract) per control:
  privileged        V iff any container sets securityContext.privileged=true
  host_pid          V iff pod spec hostPID=true
  non_root          V iff (no runAsNonRoot=true anywhere) AND (runAsUser
                    missing or 0) for some container
  sa_token_pod      V iff pod spec automountServiceAccountToken is not
                    explicitly false
  hostpath          V iff any volume declares hostPath
  no_liveness       V iff a main container lacks livenessProbe
  no_cpu_limit      V iff a main container lacks resources.limits.cpu
  img_unspec        V iff an image reference is unpinned (no tag) or tagged
                    :latest
  cp_anonymous_auth V iff apiserver lacks --anonymous-auth=false
  cp_audit_maxage   V iff --audit-log-maxage present with value < 30;
                    absent is IE ("set as appropriate" is not decidable)
  etcd_client_auth  V iff etcd container lacks --client-cert-auth=true
  psp_privileged    V iff a PSP does not explicitly set spec.privileged=false
"""
import os
import sys
import json
import yaml
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")

sys.path.insert(0, HERE)
from canonical_rules import build_rules  # registry metadata ONLY


def docs_of(path):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        for d in yaml.safe_load_all(text):
            if isinstance(d, dict):
                out.append(d)
    except Exception:
        pass
    return out


def pod_specs_of(docs):
    """Independent pod-spec extraction (kind-aware unwrapping)."""
    for d in docs:
        kind = d.get("kind", "")
        spec = d.get("spec") or {}
        if kind == "Pod":
            yield spec
        elif kind == "CronJob":
            yield (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"):
            yield (spec.get("template") or {}).get("spec") or {}


def all_containers(ps):
    return [c for c in (ps.get("initContainers") or [])] + \
           [c for c in (ps.get("containers") or [])]


def main_containers(ps):
    return list(ps.get("containers") or [])


def cmdline(c):
    return [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]


def flag_vals(cl, flag):
    return [a[len(flag) + 1:] for a in cl if a.startswith(flag + "=")]


def is_cp_pod(d, comps=("kube-apiserver",)):
    labels = ((d.get("metadata") or {}).get("labels") or {})
    if labels.get("component") in comps:
        return True
    spec = d.get("spec") or {}
    for c in all_containers(spec):
        for a in cmdline(c):
            if a.rsplit("/", 1)[-1] in comps:
                return True
    return False


def is_etcd_pod(d):
    return is_cp_pod(d, comps=("etcd",))


# ---------------- independent predicates ----------------
def p_privileged(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        seen = True
        for c in all_containers(ps):
            if ((c.get("securityContext") or {}).get("privileged")) is True:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_host_pid(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        seen = True
        if ps.get("hostPID") is True:
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_non_root(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        for c in all_containers(ps):
            seen = True
            sc_c = c.get("securityContext") or {}
            sc_p = ps.get("securityContext") or {}
            if sc_c.get("runAsNonRoot") is True or sc_p.get("runAsNonRoot") is True:
                continue
            u = sc_c.get("runAsUser", sc_p.get("runAsUser"))
            if u is None or u == 0:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_sa_token_pod(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        seen = True
        if ps.get("automountServiceAccountToken") is not False:
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_hostpath(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        seen = True
        for v in ps.get("volumes") or []:
            if "hostPath" in v:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_no_liveness(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        for c in main_containers(ps):
            seen = True
            if "livenessProbe" not in c:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_no_cpu_limit(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        for c in main_containers(ps):
            seen = True
            if not ((c.get("resources") or {}).get("limits") or {}).get("cpu"):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_img_unspec(path):
    docs = docs_of(path)
    seen = False
    for ps in pod_specs_of(docs):
        for c in all_containers(ps):
            seen = True
            img = str(c.get("image") or "")
            if "@" in img:
                img = img.split("@")[0]
            if ":" not in img:
                return "VIOLATING"          # unpinned
            if img.split(":")[-1] == "latest":
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_cp_anonymous_auth(path):
    docs = docs_of(path)
    seen = False
    for d in docs:
        if d.get("kind") == "Pod" and is_cp_pod(d):
            seen = True
            for c in all_containers(d.get("spec") or {}):
                vals = flag_vals(cmdline(c), "--anonymous-auth")
                if not vals or not all(v.lower() == "false" for v in vals):
                    return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_cp_audit_maxage(path):
    docs = docs_of(path)
    seen = False
    for d in docs:
        if d.get("kind") == "Pod" and is_cp_pod(d):
            seen = True
            for c in all_containers(d.get("spec") or {}):
                vals = flag_vals(cmdline(c), "--audit-log-maxage")
                if not vals:
                    return "INSUFFICIENT_EVIDENCE"   # "or as appropriate"
                try:
                    if any(int(v) < 30 for v in vals):
                        return "VIOLATING"
                except ValueError:
                    return "INSUFFICIENT_EVIDENCE"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_etcd_client_auth(path):
    docs = docs_of(path)
    seen = False
    for d in docs:
        if d.get("kind") == "Pod" and is_etcd_pod(d):
            seen = True
            for c in all_containers(d.get("spec") or {}):
                vals = flag_vals(cmdline(c), "--client-cert-auth")
                if not vals or not all(v.lower() == "true" for v in vals):
                    return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_psp_privileged(path):
    docs = docs_of(path)
    seen = False
    for d in docs:
        if d.get("kind") == "PodSecurityPolicy":
            seen = True
            if (d.get("spec") or {}).get("privileged") is not False:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


CONTROLS = [
    ("privileged",        ["psp-deny-privileged-container"], p_privileged),
    ("host_pid",          ["host-pid-privileges"], p_host_pid),
    ("non_root",          ["non-root-containers"], p_non_root),
    ("sa_token_pod",      ["automount-default-service-account"], p_sa_token_pod),
    ("hostpath",          ["alert-any-hostpath"], p_hostpath),
    ("no_liveness",       ["configured-liveness-probe"], p_no_liveness),
    ("no_cpu_limit",      ["resources-cpu-limits"], p_no_cpu_limit),
    ("img_unspec",        ["used-unspecific-image-tags"], p_img_unspec),
    ("cp_anonymous_auth", ["ensure-that-the-api-server-anonymous-auth-argument-is-set-to-false"], p_cp_anonymous_auth),
    ("cp_audit_maxage",   ["ensure-that-the-api-server-audit-log-maxage-argument-is-set-to-30-or-as-appropriate"], p_cp_audit_maxage),
    ("etcd_client_auth",  ["etcd-client-auth-cert"], p_etcd_client_auth),
    ("psp_privileged",    ["psp-deny-privileged-container"], p_psp_privileged),
]


def kappa(cm):
    """Cohen's kappa for a confusion matrix {gold: {pred: n}}."""
    n = sum(cm[g][p] for g in cm for p in cm[g])
    if not n:
        return None
    po = sum(cm[g][g] for g in cm) / n
    gold = {g: sum(cm[g].values()) / n for g in cm}
    pred = defaultdict(float)
    for g in cm:
        for p, k in cm[g].items():
            pred[p] += k / n
    pe = sum(gold[g] * pred[g] for g in gold)
    return (po - pe) / (1 - pe) if pe < 1 else None


def main():
    rules = {r.id: r for r in build_rules()}
    # files per policy dir from the benchmark walk
    files_by_dir = defaultdict(list)
    for dp, _, fs in os.walk(BENCH):
        for fn in fs:
            if fn.endswith((".yaml", ".yml")):
                fp = os.path.join(dp, fn)
                files_by_dir[fp.replace("\\", "/").split("/")[-2]].append(fp)

    per_control = {}
    pooled = defaultdict(lambda: defaultdict(int))
    n_pairs = 0
    for rid, dirs, fn in CONTROLS:
        cm = defaultdict(lambda: defaultdict(int))
        agree = 0
        total = 0
        for d in dirs:
            oracle_rule = rules.get(rid)
            if oracle_rule is None or d not in oracle_rule.dirs:
                raise SystemExit("registry mismatch: %s not scoped to %s" % (rid, d))
            for fp in files_by_dir.get(d, []):
                v_oracle = oracle_rule.check(docs_of(fp), fp)
                v_ind = fn(fp)
                cm[v_oracle][v_ind] += 1
                total += 1
                if v_oracle == v_ind:
                    agree += 1
        for g in cm:
            for p in cm[g]:
                pooled[g][p] += cm[g][p]
        n_pairs += total
        per_control[rid] = {
            "files": total, "agree": agree,
            "agreement_pct": round(100 * agree / max(1, total), 1),
            "confusion": {g: dict(cm[g]) for g in cm},
        }
        print("[e13] %-18s %3d/%-3d = %5.1f%%" % (rid, agree, total, per_control[rid]["agreement_pct"]))

    res = {
        "n_controls": len(CONTROLS),
        "n_pairs": n_pairs,
        "per_control": per_control,
        "pooled_agreement_pct": round(100 * sum(pooled[g][p] for g in pooled for p in pooled[g] if g == p) / max(1, n_pairs), 2),
        "pooled_cohens_kappa": round(kappa(pooled), 4),
        "confusion_gold_x_independent": {g: dict(pooled[g]) for g in pooled},
    }
    json.dump(res, open(os.path.join(OUT, "e13_independent_annotation.json"), "w",
                        encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[e13] pooled: %d pairs, agreement %.2f%%, kappa %.4f"
          % (n_pairs, res["pooled_agreement_pct"], res["pooled_cohens_kappa"]))


if __name__ == "__main__":
    main()
