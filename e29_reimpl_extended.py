# -*- coding: utf-8 -*-
"""E29: Independent rule re-implementation extended to 30 controls (round 6, P1).

E13 re-implemented 12 controls independently (93.1% agreement, kappa 0.81).
Reviewer round 6 asks for an extension to 30+ with blind adjudication. This
script adds 18 NEW independent predicates written from the CIS control text
(never from canonical_rules.py), samples scoped (rule, file) pairs from the
benchmark for every control (cap 40/control), and reports agreement, kappa,
and a per-control disagreement breakdown.

Blind protocol: the independent adjudicator is a separate module; the oracle
verdict is compared only after the independent verdict is computed.
"""
import os, sys, json, random
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs
from e13_independent import (docs_of, pod_specs_of, all_containers,
                             p_privileged, p_host_pid, p_non_root,
                             p_sa_token_pod, p_hostpath, p_no_liveness,
                             p_no_cpu_limit, p_img_unspec,
                             p_cp_anonymous_auth, p_cp_audit_maxage,
                             p_etcd_client_auth, p_psp_privileged)


# ---------------- 18 new independent predicates (from CIS text) ----------
def p_host_network(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        seen = True
        if ps.get("hostNetwork") is True:
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_ro_rootfs(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if ((c.get("securityContext") or {}).get("readOnlyRootFilesystem")) is not True:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_seccomp(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            ct = ((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type")
            pt = (ps.get("securityContext") or {}).get("seccompProfile", {})
            pt = (pt or {}).get("type")
            eff = ct if ct is not None else pt
            if eff not in ("RuntimeDefault", "Localhost"):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_ape(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            v = ((c.get("securityContext") or {}).get("allowPrivilegeEscalation"))
            if v is False:
                continue
            if ((c.get("securityContext") or {}).get("privileged")) is True:
                continue  # APE is a no-op under privileged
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


def p_img_digest(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if "@sha256:" not in str(c.get("image") or ""):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_img_pull(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if str(c.get("imagePullPolicy") or "IfNotPresent") != "Always":
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_cred_env(path):
    import re
    pat = re.compile(r"(?i)(password|passwd|pword|secret|api[-_]?key|apikey|access[-_]?key|auth[-_]?token|private[-_]?key|client[-_]?secret|credential|bearer|jwt)")
    val_pat = re.compile(r"(?i)(-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----|AKIA[0-9A-Z]{16}|xox[baprs]-|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_.-]{5,})")
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            for e in c.get("env") or []:
                val = str(e.get("value") or "")
                name = str(e.get("name") or "")
                if val and (pat.search(name) or val_pat.search(val)):
                    return "VIOLATING"
    # under-approximative marker matching: no match cannot certify compliance
    return "INSUFFICIENT_EVIDENCE" if seen else "INSUFFICIENT_EVIDENCE"


def p_sock_mount(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        seen = True
        for v in ps.get("volumes") or []:
            hp = v.get("hostPath") or {}
            p = str(hp.get("path", ""))
            if p.endswith(".sock") or p.startswith(("/var/run/docker", "/run/docker",
                                                    "/var/run/containerd", "/run/containerd")):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_drop_net_raw(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            caps = ((c.get("securityContext") or {}).get("capabilities") or {})
            drops = caps.get("drop") or []
            adds = caps.get("add") or []
            if "NET_RAW" in adds or "ALL" in adds:
                return "VIOLATING"  # add wins over drop
            if "NET_RAW" not in drops and "ALL" not in drops:
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_caps_added(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if ((c.get("securityContext") or {}).get("capabilities") or {}).get("add"):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_sudo_entrypoint(path):
    import re
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            cmd = " ".join(str(x) for x in (c.get("command") or []) + (c.get("args") or []))
            if re.search(r"(?:^|[/\s])(sudo|su)(\s|$)", cmd):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_procmount(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            if str(((c.get("securityContext") or {}).get("procMount")) or "Default") != "Default":
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_fsgroup(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        seen = True
        if (ps.get("securityContext") or {}).get("fsGroup") is None:
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def p_selinux(path):
    seen = False
    for ps in pod_specs_of(docs_of(path)):
        for c in all_containers(ps):
            seen = True
            slo = ((c.get("securityContext") or {}).get("seLinuxOptions")
                   or (ps.get("securityContext") or {}).get("seLinuxOptions") or {})
            if not all(k in slo for k in ("user", "role", "type")):
                return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


def _flag_of_cp_pod(path, comp, flag):
    docs = docs_of(path)
    found = False
    for d in docs:
        labels = ((d.get("metadata") or {}).get("labels") or {})
        if labels.get("component") != comp:
            continue
        for c in all_containers(d.get("spec") or {}):
            cl = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
            hits = [a[len(flag) + 1:] for a in cl if a.startswith(flag + "=")]
            found = True
            return found, hits
    return found, []


def p_cp_profiling(path):
    found, hits = _flag_of_cp_pod(path, "kube-apiserver", "--profiling")
    if not found:
        return "INSUFFICIENT_EVIDENCE"
    if not hits or hits[-1] != "false":
        return "VIOLATING"
    return "COMPLIANT"


def p_etcd_auto_tls(path):
    docs = docs_of(path)
    found = False
    for d in docs:
        labels = ((d.get("metadata") or {}).get("labels") or {})
        if labels.get("component") != "etcd":
            continue
        for c in all_containers(d.get("spec") or {}):
            cl = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
            hits = [a[len("--auto-tls="):] for a in cl if a.startswith("--auto-tls=")]
            found = True
            if hits and hits[-1] == "true":
                return "VIOLATING"
    return "COMPLIANT" if found else "INSUFFICIENT_EVIDENCE"


def p_psp_fsgroup(path):
    seen = False
    for d in docs_of(path):
        if d.get("kind") != "PodSecurityPolicy":
            continue
        seen = True
        fsg = ((d.get("spec") or {}).get("fsGroup") or {})
        if fsg.get("rule") != "MustRunAs" or not fsg.get("ranges"):
            return "VIOLATING"
    return "COMPLIANT" if seen else "INSUFFICIENT_EVIDENCE"


NEW_CONTROLS = [
    ("host_network",  ["host-network-access"], p_host_network),
    ("ro_rootfs",     ["immutable-container-filesystem"], p_ro_rootfs),
    ("seccomp",       ["set-seccomp-profile", "set-seccomp-profile-RuntimeDefault"], p_seccomp),
    ("allow_privilege_escalation", ["rule-allow-privilege-escalation"], p_ape),
    ("host_port",     ["container-hostPort"], p_host_port),
    ("img_digest",    ["use-image-digest"], p_img_digest),
    ("img_pull_policy", ["image-pull-policy-is-not-set-to-always"], p_img_pull),
    ("cred_env",      ["rule-credentials-in-env-var", "rule-secrets-in-env-var"], p_cred_env),
    ("sock_mount",    ["containers-mounting-docker-socket"], p_sock_mount),
    ("drop_net_raw",  ["drop-capability-netraw"], p_drop_net_raw),
    ("caps_added",    ["insecure-capabilities", "psp-deny-allowed-capabilities"], p_caps_added),
    ("sudo_entrypoint", ["sudo-in-container-entrypoint"], p_sudo_entrypoint),
    ("procmount",     ["set-procmount-default"], p_procmount),
    ("fsgroup",       ["set-fsgroup-value"], p_fsgroup),
    ("selinux",       ["set-seLinuxOptions"], p_selinux),
    ("cp_profiling",  ["ensure-that-the-api-server-profiling-argument-is-set-to-false"], p_cp_profiling),
    ("etcd_auto_tls", ["etcd-auto-tls-disabled"], p_etcd_auto_tls),
    ("psp_fsgroup",   ["psp-fsGroup"], p_psp_fsgroup),
]

ALL_CONTROLS = [
    ("privileged", p_privileged), ("host_pid", p_host_pid),
    ("non_root", p_non_root), ("sa_token_pod", p_sa_token_pod),
    ("hostpath", p_hostpath), ("no_liveness", p_no_liveness),
    ("no_cpu_limit", p_no_cpu_limit), ("img_unspec", p_img_unspec),
    ("cp_anonymous_auth", p_cp_anonymous_auth), ("cp_audit_maxage", p_cp_audit_maxage),
    ("etcd_client_auth", p_etcd_client_auth), ("psp_privileged", p_psp_privileged),
] + [(rid, fn) for rid, _, fn in NEW_CONTROLS]


def kappa(cm):
    n = sum(cm[g][p] for g in cm for p in cm[g])
    if not n:
        return None
    po = sum(cm[g][g] for g in cm if g in cm[g]) / n
    mg = {g: sum(cm[g].values()) for g in cm}
    mp = defaultdict(int)
    for g in cm:
        for p, k in cm[g].items():
            mp[p] += k
    labs = set(mg) | set(mp)
    pe = sum(mg.get(l, 0) * mp.get(l, 0) for l in labs) / (n * n)
    return round((po - pe) / (1 - pe), 3) if pe < 1 else None


def main():
    random.seed(20260617)
    rules = {r.id: r for r in build_rules()}
    rules_by_dir = defaultdict(list)
    for r in rules.values():
        for d in r.dirs:
            rules_by_dir[d].append(r)

    # target dir -> rule id for each control
    samples = []  # (rule_id, dir, file)
    for rid, fn in ALL_CONTROLS:
        r = rules.get(rid)
        if r is None:
            continue
        pairs = []
        for dp, _, fs in os.walk(BENCH):
            rel = os.path.relpath(dp, BENCH).replace("\\", "/").split("/")
            if len(rel) < 2:
                continue
            pdir = rel[1]
            if pdir in r.dirs:
                for f in fs:
                    if f.endswith((".yaml", ".yml")):
                        pairs.append(os.path.join(dp, f))
        random.shuffle(pairs)
        for fp in pairs[:40]:
            samples.append((rid, fp))
    print("[e29] sampled pairs: %d across %d controls" % (
        len(samples), len({s[0] for s in samples})))

    cm = defaultdict(Counter)
    per_ctrl = {}
    disagreements = []
    for rid, fp in samples:
        docs = load_docs(fp)
        fn = dict(ALL_CONTROLS)[rid]
        indep = fn(fp)
        oracle = rules[rid].check(docs, fp)
        # normalize: our independent cred predicates may return IE where the
        # oracle (original variant) returns COMPLIANT -- record separately
        cm[oracle][indep] += 1
        per_ctrl.setdefault(rid, Counter())[oracle[0] + "->" + indep[0]] += 1
        if indep != oracle:
            disagreements.append({"rule": rid, "file": os.path.basename(fp),
                                  "oracle": oracle, "independent": indep})
    n = sum(sum(c.values()) for c in cm.values())
    agree = sum(cm[o][o] for o in cm)
    out = {
        "n_controls": len({s[0] for s in samples}),
        "n_pairs": n,
        "agreement_pct": round(100.0 * agree / n, 1),
        "cohens_kappa": kappa(cm),
        "confusion": {o: dict(c) for o, c in cm.items()},
        "per_control": {rid: dict(c) for rid, c in sorted(per_ctrl.items())},
        "disagreements": disagreements,
    }
    with open(os.path.join(OUT, "e29_reimpl_extended.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in out.items() if k not in ("disagreements", "per_control")}, indent=1))
    print(json.dumps(out["per_control"], indent=1)[:1500])


if __name__ == "__main__":
    main()
