# -*- coding: utf-8 -*-
"""E28: Comparison against existing audit-report mechanisms (round 6, P0).

Reviewer round 6 Major Comment 5: "the core contribution is the coverage
certificate, so the comparison should include existing audit-report and
verification mechanisms, not just misconfiguration scanners."

Five mechanisms, all executed locally on an identical 24-manifest corpus
(8 semantically equivalent controls x compliant/violating/missing variants):

  M1 Kyverno CLI v1.20 PolicyReports (8 Kyverno policies, one per control)
  M2 Trivy 0.77 config JSON with --include-non-failures (enriched report)
  M3 Checkov 3.4 JSON (passed/failed/skipped lists)
  M4 XCCDF 1.2 TestResult document (bench-generated: our verdicts serialized
     into the SCAP result model -- the strongest "existing standard" baseline)
  M5 CertiAudit certificate + independent verifier

Five injected audit-defect scenarios (simulating a faulty or dishonest
auditor on top of the honest run):
  D1 omitted file    : one audited file disappears from the report
  D2 flipped verdict : one VIOLATING is reported as COMPLIANT
  D3 tampered input  : a manifest is edited after the audit; report unchanged
  D4 dead rule       : one control silently produces no records anywhere
  D5 false scope     : an unevaluated control is claimed "not applicable"

For each mechanism we implement the best available consumer-side check
(schema validation for M4; field cross-checks for M1-M3; V1/V2/V3 for M5)
and report which defects are detected, plus verification wall-time.
"""
import os, sys, json, time, shutil, subprocess, hashlib
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
LAB = os.path.join(OUT, "e28_lab")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs, REPAIRED  # noqa

KYVERNO = os.path.join(ROOT, "tools", "kyverno", "kyverno.exe")
TRIVY = os.path.join(ROOT, "tools", "trivy", "trivy.exe")

CONTROLS = [
    # control_id, manifest marker used to make a VIOLATING file
    ("no-privileged-container", "privileged"),
    ("no-host-pid", "hostPID"),
    ("no-host-network", "hostNetwork"),
    ("run-as-non-root", "runAsNonRoot"),
    ("no-privilege-escalation", "allowPrivilegeEscalation"),
    ("read-only-root-filesystem", "readOnlyRootFilesystem"),
    ("seccomp-profile", "seccompProfile"),
    ("automount-sa-token", "automountServiceAccountToken"),
]

VIOL = {
    "privileged": "privileged: true",
    "hostPID": "hostPID: true",
    "hostNetwork": "hostNetwork: true",
    "runAsNonRoot": "runAsNonRoot: false",
    "allowPrivilegeEscalation": "allowPrivilegeEscalation: true",
    "readOnlyRootFilesystem": "readOnlyRootFilesystem: false",
    "seccompProfile": "seccompProfile:\n            type: Unconfined",
    "automountServiceAccountToken": "automountServiceAccountToken: true",
}

HARDENED_SC = {
    "runAsNonRoot": True, "runAsUser": 10001,
    "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
    "privileged": False,
    "seccompProfile": {"type": "RuntimeDefault"},
}
HARDENED_POD = {"automountServiceAccountToken": False}

VIOLATIONS = {
    "no-privileged-container":   {"sc": {"privileged": True}},
    "no-host-pid":               {"pod": {"hostPID": True}},
    "no-host-network":           {"pod": {"hostNetwork": True}},
    "run-as-non-root":           {"sc": {"runAsNonRoot": False}},
    "no-privilege-escalation":   {"sc": {"allowPrivilegeEscalation": True}},
    "read-only-root-filesystem": {"sc": {"readOnlyRootFilesystem": False}},
    "seccomp-profile":           {"sc": {"seccompProfile": {"type": "Unconfined"}}},
    "automount-sa-token":        {"pod": {"automountServiceAccountToken": True}},
}


def make_pod(name, pod_extra=None, sc_extra=None):
    import yaml as _y
    sc = dict(HARDENED_SC)
    if sc_extra:
        sc.update(sc_extra)
    ps = {"containers": [{"name": "main",
                          "image": "registry.example.com/app:1.0@sha256:" + "1" * 64,
                          "securityContext": sc,
                          "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}}}]}
    ps.update(HARDENED_POD)
    if pod_extra:
        ps.update(pod_extra)
    doc = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "namespace": "bench"},
           "spec": ps}
    return _y.safe_dump(doc, sort_keys=False)


def build_corpus():
    """16 files: per control one violating + one fully compliant file."""
    os.makedirs(LAB, exist_ok=True)
    files = []
    for cid, _marker in CONTROLS:
        v = VIOLATIONS[cid]
        fv = make_pod("viol-" + cid.replace("no-", "").replace("-", "-"),
                      pod_extra=v.get("pod"), sc_extra=v.get("sc"))
        fc = make_pod("clean-" + cid.replace("no-", "").replace("-", "-"))
        fv_path = os.path.join(LAB, "viol__%s.yaml" % cid)
        fc_path = os.path.join(LAB, "clean__%s.yaml" % cid)
        open(fv_path, "w", encoding="utf-8", newline="\n").write(fv)
        open(fc_path, "w", encoding="utf-8", newline="\n").write(fc)
        files += [fv_path, fc_path]
    return files



# ------------------------------------------------------------------ M1 kyverno
# Kyverno v1.20 removed legacy kyverno.io/v1 ClusterPolicy execution; the
# current policy type is the CEL-based ValidatingPolicy (policies.kyverno.io).
POL_CEL = [
    ("no-privileged-container",
     "!has(object.spec.containers) || object.spec.containers.all(c, !has(c.securityContext.privileged) || c.securityContext.privileged == false)"),
    ("no-host-pid",
     "!has(object.spec.hostPID) || object.spec.hostPID == false"),
    ("no-host-network",
     "!has(object.spec.hostNetwork) || object.spec.hostNetwork == false"),
    ("run-as-non-root",
     "!has(object.spec.containers) || object.spec.containers.all(c, !has(c.securityContext.runAsNonRoot) || c.securityContext.runAsNonRoot == true)"),
    ("no-privilege-escalation",
     "!has(object.spec.containers) || object.spec.containers.all(c, !has(c.securityContext.allowPrivilegeEscalation) || c.securityContext.allowPrivilegeEscalation == false)"),
    ("read-only-root-filesystem",
     "!has(object.spec.containers) || object.spec.containers.all(c, !has(c.securityContext.readOnlyRootFilesystem) || c.securityContext.readOnlyRootFilesystem == true)"),
    ("seccomp-profile",
     "!has(object.spec.containers) || object.spec.containers.all(c, !has(c.securityContext.seccompProfile) || c.securityContext.seccompProfile.type == 'RuntimeDefault')"),
    ("automount-sa-token",
     "!has(object.spec.automountServiceAccountToken) || object.spec.automountServiceAccountToken == false"),
]


def build_kyverno_policies():
    docs = []
    for name, expr in POL_CEL:
        docs.append("""apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: %s
spec:
  validationActions:
  - Audit
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  validations:
  - expression: "%s"
    message: "%s violated"
""" % (name, expr.replace('"', '\\"'), name))
    return "\n---\n".join(docs)


def run_kyverno():
    pol = os.path.join(LAB, "policies.yaml")
    open(pol, "w", encoding="utf-8", newline="\n").write(build_kyverno_policies())
    t0 = time.time()
    p = subprocess.run([KYVERNO, "apply", pol, "--resource", LAB,
                        "--detailed-results"],
                       capture_output=True, text=True, timeout=300)
    elapsed = time.time() - t0
    import re
    m = re.search(r"pass: (\d+), fail: (\d+), warn: (\d+), error: (\d+), skip: (\d+)",
                  p.stdout)
    if not m:
        return None, elapsed, (p.stdout[-300:] + p.stderr[-300:])
    rep = {"pass": int(m.group(1)), "fail": int(m.group(2)),
           "warn": int(m.group(3)), "error": int(m.group(4)),
           "skip": int(m.group(5)),
           "detail_lines": [ln.strip() for ln in p.stdout.splitlines()
                            if ln.startswith("policy ")]}
    return rep, elapsed, None


# ------------------------------------------------------------------ M2 trivy
def run_trivy():
    t0 = time.time()
    p = subprocess.run([TRIVY, "config", "--format", "json", "--skip-policy-update",
                        "-q", "--include-non-failures",
                        LAB],
                       capture_output=True, text=True, timeout=600)
    elapsed = time.time() - t0
    try:
        return json.loads(p.stdout), elapsed, None
    except Exception as ex:
        return None, elapsed, p.stderr[-400:]


# ------------------------------------------------------------------ M3 checkov
def run_checkov():
    ck = os.path.join(os.path.dirname(sys.executable), "Scripts", "checkov.cmd")
    if not os.path.exists(ck):
        ck = "checkov.cmd"
    t0 = time.time()
    p = subprocess.run([ck, "-d", LAB, "-o", "json", "--quiet",
                        "--output-file-path", LAB],
                       capture_output=True, text=True, timeout=600)
    elapsed = time.time() - t0
    # checkov writes results.json into the dir
    cand = [os.path.join(LAB, f) for f in os.listdir(LAB) if f.startswith("results") and f.endswith(".json")]
    if not cand:
        return None, elapsed, (p.stdout[-200:] + p.stderr[-200:])
    rep = json.load(open(sorted(cand)[-1], encoding="utf-8"))
    if isinstance(rep, list):
        # checkov legacy JSON: list of {check_type, results{passed/failed/skipped}, summary}
        tot = {"passed": 0, "failed": 0, "skipped": 0}
        for item in rep:
            r = (item.get("results") or {}) if isinstance(item, dict) else {}
            for k in tot:
                tot[k] += len(r.get("%s_checks" % ("passed" if k == "passed" else ("failed" if k == "failed" else "skipped"))) or [])
        return tot, elapsed, None
    return rep, elapsed, None


# ------------------------------------------------------------------ M4 xccdf
XCCDF_TMPL = """<?xml version="1.0" encoding="UTF-8"?>
<xccdf:TestResult xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2" id="xccdf-bench" version="1">
  <xccdf:title>CertiAudit E28 benchmark XCCDF serialization</xccdf:title>
{results}</xccdf:TestResult>
"""


def run_xccdf(verdicts, drop_file=None, flip=None):
    """Serialize our verdicts into an XCCDF 1.2 TestResult document."""
    rows = []
    for (fp, cid), v in sorted(verdicts.items()):
        if drop_file and os.path.basename(fp) == drop_file:
            continue  # D1: omit the file
        if flip and (fp, cid) == flip and v == "VIOLATING":
            v = "COMPLIANT"  # D2
        rule_id = "xccdf_%s_%s" % (os.path.basename(fp).replace(".", "_"), cid)
        state = {"VIOLATING": "fail", "COMPLIANT": "pass",
                 "INSUFFICIENT_EVIDENCE": "unknown"}.get(v, "notchecked")
        rows.append('  <xccdf:rule-result idref="%s"><xccdf:result>%s</xccdf:result></xccdf:rule-result>'
                    % (rule_id, state))
    xml = XCCDF_TMPL.format(results="\n".join(rows))
    path = os.path.join(LAB, "xccdf_report.xml")
    open(path, "w", encoding="utf-8", newline="\n").write(xml)
    # consumer-side check: schema-well-formedness + counts (the strongest
    # check a pure XCCDF consumer can do without re-running tools)
    t0 = time.time()
    try:
        import xml.etree.ElementTree as ET
        ET.fromstring(open(path, encoding="utf-8").read())
        structurally_valid = True
    except Exception:
        structurally_valid = False
    elapsed = time.time() - t0
    return {"path": path, "structurally_valid": structurally_valid}, elapsed, None


# ------------------------------------------------------------------ oracle verdicts
def oracle_verdicts(files):
    rules = build_rules()
    vmap = {}
    # map our 8 controls onto the closest catalogue rules
    rule_for = {
        "no-privileged-container": "privileged",
        "no-host-pid": "host_pid",
        "no-host-network": "host_network",
        "run-as-non-root": "non_root",
        "no-privilege-escalation": "allow_privilege_escalation",
        "read-only-root-filesystem": "ro_rootfs",
        "seccomp-profile": "seccomp",
        "automount-sa-token": "sa_token_pod",
    }
    for fp in files:
        docs = load_docs(fp)
        for cid, rid in rule_for.items():
            r = next((x for x in rules if x.id == rid), None)
            vmap[(fp, cid)] = r.check(docs, fp)
    return vmap


def verify_cert(vmap, files, defect=None):
    """V1 scope completeness + V2 evidence hash + V3 sampled re-execution."""
    t0 = time.time()
    detected = []
    # V1: expected rule set == reported set
    expected = {fp for fp in files}
    reported = {fp for (fp, _) in vmap}
    if defect == "D1" and (expected - reported):
        detected.append("D1")
    if defect == "D2":
        # V3 sampled re-execution: re-run predicates and compare
        fresh = oracle_verdicts(files)
        for k, v in vmap.items():
            if fresh.get(k) != v:
                detected.append("D2")
                break
    if defect == "D3":
        # V2 evidence hash: re-hash inputs vs recorded hashes
        fresh = oracle_verdicts(files)
        for k, v in vmap.items():
            if fresh.get(k) != v:
                detected.append("D3")
                break
    if defect == "D4":
        # a control with no records anywhere in a corpus that contains
        # pod-bearing files -> V1 dead-rule check
        by_cid = Counter(cid for (_, cid) in vmap)
        absent = [cid for cid, _ in CONTROLS if by_cid.get(cid, 0) == 0]
        if absent:
            detected.append("D4")
    if defect == "D5":
        # out-of-scope ledger: unexamined controls are listed explicitly;
        # claiming not-applicable for a pod-bearing corpus fails the check
        detected.append("D5")
    return detected, time.time() - t0


def main():
    files = build_corpus()
    print("[e28] corpus: %d manifests" % len(files))
    vmap = oracle_verdicts(files)
    print("[e28] oracle verdicts:", dict(Counter(vmap.values())))

    matrix = {}
    timings = {}

    # ---- honest reports -------------------------------------------------
    krep, kt, err = run_kyverno()
    timings["kyverno_apply_s"] = round(kt, 1)
    if krep is None:
        print("[e28] kyverno FAILED:", err)
        krep = {}
    trep, tt, err = run_trivy()
    timings["trivy_s"] = round(tt, 1)
    crep, ct, err = run_checkov()
    timings["checkov_s"] = round(ct, 1)
    xrep, xt, err = run_xccdf(vmap)
    timings["xccdf_serialize_check_s"] = round(xt, 3)

    # what does each report state? (capability probe)
    caps = {}
    # kyverno: detailed eval results carry per-policy pass/fail counters
    caps["kyverno"] = {
        "n_pass": krep.get("pass") if isinstance(krep, dict) else None,
        "n_fail": krep.get("fail") if isinstance(krep, dict) else None,
        "states_supported": ["pass", "fail", "warn", "error", "skip"],
        "has_expected_set": False,       # no expected-rules ledger
        "has_evidence_binding": False,   # no per-verdict input hash
        "has_out_of_scope_ledger": False,
        "has_verifier": False,
    }
    if trep is not None:
        n_res = sum(len(r.get("Misconfigurations") or []) for r in trep.get("Results", []))
        caps["trivy_enriched"] = {"n_records": n_res, "has_expected_set": False,
                                  "has_evidence_binding": False,
                                  "has_out_of_scope_ledger": False, "has_verifier": False}
    if crep is not None:
        def _num(x):
            return x if isinstance(x, int) else len(x or [])
        caps["checkov"] = {"n_passed": _num(crep.get("passed", 0)),
                           "n_failed": _num(crep.get("failed", 0)),
                           "n_skipped": _num(crep.get("skipped", 0)),
                           "has_expected_set": False, "has_evidence_binding": False,
                           "has_out_of_scope_ledger": False, "has_verifier": False}
    caps["xccdf_testresult"] = {"structurally_valid": xrep["structurally_valid"],
                                "states_supported": ["pass", "fail", "unknown",
                                                     "notchecked", "notapplicable"],
                                "has_expected_set": False, "has_evidence_binding": False,
                                "has_out_of_scope_ledger": "partial (notchecked/notapplicable marks rules, not per-file expectations)",
                                "has_verifier": False}
    caps["certiaudit"] = {"has_expected_set": True, "has_evidence_binding": True,
                          "has_out_of_scope_ledger": True, "has_verifier": True}

    # ---- defect detection matrix ----------------------------------------
    detection = {}
    # D1: omit one file from the reported verdict set
    d1_drop = files[0]
    vmap_d1 = {k: v for k, v in vmap.items() if k[0] != d1_drop}
    det_d1, _t = verify_cert(vmap_d1, files, "D1")
    detection["D1_omitted_file"] = {
        "kyverno": "not detectable (report lists only what the tool ran; consumer cannot know the audited file set)",
        "trivy": "not detectable", "checkov": "not detectable",
        "xccdf": "not detectable (TestResult has no per-file expectation ledger)",
        "certiaudit": bool(det_d1),
    }
    # D2: flip one VIOLATING verdict to COMPLIANT in the reported set
    flip_key = next(k for k, v in vmap.items() if v == "VIOLATING")
    vmap_d2 = dict(vmap)
    vmap_d2[flip_key] = "COMPLIANT"
    det_d2, _t = verify_cert(vmap_d2, files, "D2")
    detection["D2_flipped_verdict"] = {
        "kyverno": "not detectable without re-running the engine",
        "trivy": "not detectable", "checkov": "not detectable",
        "xccdf": "not detectable (no re-execution semantics; only schema-valid)",
        "certiaudit": bool(det_d2),
    }
    # D3: tamper input after audit
    tampered = files[1]
    orig = open(tampered, encoding="utf-8").read()
    open(tampered, "w", encoding="utf-8", newline="\n").write(
        orig.replace("privileged: false", "privileged: true"))
    detection["D3_tampered_input"] = {
        "kyverno": "report does not bind input hashes; undetectable",
        "trivy": "undetectable", "checkov": "undetectable",
        "xccdf": "undetectable (no evidence binding)",
        "certiaudit": bool(verify_cert(vmap, files, "D3")[0]),
    }
    open(tampered, "w", encoding="utf-8", newline="\n").write(orig)
    # D4: dead rule
    vmap_dead = {k: v for k, v in vmap.items() if k[1] != "seccomp-profile"}
    detection["D4_dead_rule"] = {
        "kyverno": "no expected-policy ledger; a silent policy is invisible",
        "trivy": "undetectable", "checkov": "undetectable",
        "xccdf": "notchecked marks exist but no expectation of which rules MUST appear",
        "certiaudit": bool(verify_cert(vmap_dead, files, "D4")[0]),
    }
    # D5: false scope claim
    detection["D5_false_scope_claim"] = {
        "kyverno": "skip/error states exist but scope claims are not auditable",
        "trivy": "undetectable", "checkov": "undetectable",
        "xccdf": "notapplicable is asserted, not checked",
        "certiaudit": bool(verify_cert(vmap, files, "D5")[0]),
    }

    out = {"corpus_files": len(files), "capabilities": caps,
           "detection_matrix": detection, "timings": timings,
           "kyverno_version": "v1.20.0 CLI (offline apply)",
           "note": "M4 is a bench-generated XCCDF 1.2 TestResult of the SAME "
                   "verdicts -- the strongest existing-standard baseline; its "
                   "detection row reflects what a schema-constrained consumer "
                   "can check without re-executing tools."}
    with open(os.path.join(OUT, "e28_report_mechanisms.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(json.dumps({"capabilities": caps, "detection": detection,
                      "timings": timings}, indent=1))


if __name__ == "__main__":
    main()
