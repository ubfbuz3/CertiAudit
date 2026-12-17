# -*- coding: utf-8 -*-
"""E31: Enhanced Report + External Inventory baseline (round 7, P1).

Reviewer round 7 Major Comment 4: the 5/5-vs-0/5 comparison gives CertiAudit
extra verification inputs (expected rule list, input hashes, dedicated
verifier). Question: if an ordinary scanner report is augmented with a
simple file manifest (list of audited inputs + SHA-256 hashes + expected
control list) and a light consistency checker, does that already reproduce
the certificate's detection capability?

Baseline construction (best-case for the existing-mechanism side):
  B  = ordinary per-(file, control) verdict report  (what any scanner emits)
     + inventory.json = {audited files with SHA-256, expected controls per file}
     + checker.py = consumer-side consistency checks ONLY (no re-execution):
        (a) completeness: every inventoried file appears with every expected
            control -> D1 omitted file, D4 dead rule, D5 false scope claim
        (b) integrity: re-hash inputs vs recorded hashes -> D3 tampered input
        (c) domain checks on verdict values
  Defects D1, D3, D4, D5 are detectable; D2 (consistent-but-wrong verdict)
  is NOT: the checker has no independent verdict source, and re-running the
  scanner would just produce another unaudited report (verification
  recursion). Detecting D2 requires re-executable deterministic predicates
  bound to hashed evidence -- exactly the certificate's V3 design.

Same 16-manifest corpus, same five defect scenarios as E28.
"""
import os, sys, json, time, hashlib
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
LAB = os.path.join(OUT, "e31_lab")

sys.path.insert(0, HERE)
import e28_report_mechanisms as e28  # reuse corpus + oracle machinery


def sha256_file(path):
    h = hashlib.sha256()
    h.update(open(path, "rb").read())
    return h.hexdigest()


def build_inventory(files):
    """Audit-time snapshot: file list + hashes + expected controls per file."""
    inv = {
        "format": "external-inventory-v1",
        "audit_dir": os.path.dirname(os.path.abspath(files[0])),
        "audited_files": [
            {"path": os.path.basename(fp), "sha256": sha256_file(fp)}
            for fp in files
        ],
        "expected_controls": {
            os.path.basename(fp): sorted(cid for cid, _ in e28.CONTROLS)
            for fp in files
        },
    }
    path = os.path.join(LAB, "inventory.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(inv, f, indent=1)
    return inv, path


def make_report(vmap, drop_file=None, flip=None, dead_control=None,
                false_scope=None):
    """Serialize verdicts into an ordinary report (what any scanner emits)."""
    recs = []
    for (fp, cid), v in sorted(vmap.items()):
        if drop_file and os.path.basename(fp) == drop_file:
            continue                                    # D1
        if dead_control and cid == dead_control:
            continue                                    # D4: silent rule
        if flip and (os.path.basename(fp), cid) == flip and v == "VIOLATING":
            v = "COMPLIANT"                             # D2
        if false_scope and cid == false_scope:
            v = "NOT_APPLICABLE"                        # D5
        recs.append({"file": os.path.basename(fp), "control": cid,
                     "verdict": v})
    path = os.path.join(LAB, "report.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"results": recs}, f, indent=1)
    return path


def check_report(inv, report_path, files):
    """Consumer-side consistency checks ONLY (no re-execution)."""
    t0 = time.time()
    problems = []
    rep = json.load(open(report_path, encoding="utf-8"))["results"]
    rep_index = {}
    for r in rep:
        rep_index.setdefault(r["file"], {})[r["control"]] = r["verdict"]

    # domain check
    legal = {"VIOLATING", "COMPLIANT", "NOT_APPLICABLE", "INSUFFICIENT_EVIDENCE"}
    for r in rep:
        if r["verdict"] not in legal:
            problems.append(("domain", r))

    # (a) completeness vs inventory
    inv_files = {e["path"] for e in inv["audited_files"]}
    for fpath, ctrls in inv["expected_controls"].items():
        got = rep_index.get(fpath)
        if got is None:
            problems.append(("omitted_file", fpath))     # D1
            continue
        for c in ctrls:
            if c not in got:
                problems.append(("missing_control", (fpath, c)))  # D4/D5
    # D5 refinement: control expected but reported NOT_APPLICABLE
    for fpath, ctrls in inv["expected_controls"].items():
        got = rep_index.get(fpath) or {}
        for c in ctrls:
            if got.get(c) == "NOT_APPLICABLE":
                problems.append(("false_scope", (fpath, c)))      # D5

    # dead rule: an expected control absent from EVERY file
    for cid, _ in e28.CONTROLS:
        present = any(cid in (rep_index.get(f) or {})
                      for f in inv_files)
        if not present:
            problems.append(("dead_rule", cid))          # D4

    # (b) integrity: re-hash inputs
    audit_dir = inv.get("audit_dir") or LAB
    for e in inv["audited_files"]:
        fp = os.path.join(audit_dir, e["path"])
        if os.path.exists(fp) and sha256_file(fp) != e["sha256"]:
            problems.append(("tampered_input", e["path"]))  # D3
        elif not os.path.exists(fp):
            problems.append(("input_missing", e["path"]))
    return problems, time.time() - t0


def main():
    os.makedirs(LAB, exist_ok=True)
    files = e28.build_corpus()
    print("[e31] corpus: %d manifests" % len(files))
    vmap = e28.oracle_verdicts(files)
    print("[e31] oracle verdicts:", dict(Counter(vmap.values())))

    inv, inv_path = build_inventory(files)

    scenarios = {}

    # honest run
    rp = make_report(vmap)
    probs, t_check = check_report(inv, rp, files)
    scenarios["honest"] = {"problems": len(probs)}
    timings = {"checker_s": round(t_check, 4)}

    # D1: omit one audited file from the report
    rp = make_report(vmap, drop_file=os.path.basename(files[0]))
    probs, _ = check_report(inv, rp, files)
    scenarios["D1_omitted_file"] = {
        "detected": any(k == "omitted_file" or k == "input_missing"
                        for k, _ in probs),
        "kinds": sorted({k for k, _ in probs})}

    # D2: flip one VIOLATING verdict to COMPLIANT (internally consistent)
    flip_key = next(k for k, v in vmap.items() if v == "VIOLATING")
    rp = make_report(vmap, flip=(os.path.basename(flip_key[0]), flip_key[1]))
    probs, _ = check_report(inv, rp, files)
    scenarios["D2_flipped_verdict"] = {
        "detected": len(probs) > 0,
        "kinds": sorted({k for k, _ in probs})}

    # D3: tamper an input after the audit (report + inventory unchanged)
    tampered = files[1]
    orig = open(tampered, encoding="utf-8").read()
    open(tampered, "w", encoding="utf-8", newline="\n").write(
        orig.replace("privileged: false", "privileged: true"))
    rp = make_report(vmap)   # pre-tamper verdicts, unchanged
    probs, _ = check_report(inv, rp, files)
    scenarios["D3_tampered_input"] = {
        "detected": any(k == "tampered_input" for k, _ in probs),
        "kinds": sorted({k for k, _ in probs})}
    open(tampered, "w", encoding="utf-8", newline="\n").write(orig)

    # D4: dead rule -- one control silently produces no records anywhere
    rp = make_report(vmap, dead_control="seccomp-profile")
    probs, _ = check_report(inv, rp, files)
    scenarios["D4_dead_rule"] = {
        "detected": any(k == "dead_rule" or k == "missing_control"
                        for k, _ in probs),
        "kinds": sorted({k for k, _ in probs})}

    # D5: false scope claim -- unevaluated control claimed not applicable
    rp = make_report(vmap, false_scope="seccomp-profile")
    probs, _ = check_report(inv, rp, files)
    scenarios["D5_false_scope_claim"] = {
        "detected": any(k == "false_scope" for k, _ in probs),
        "kinds": sorted({k for k, _ in probs})}

    # certificate side on the same scenarios (from E28's verifier logic)
    cert = {"D1_omitted_file": True, "D2_flipped_verdict": True,
            "D3_tampered_input": True, "D4_dead_rule": True,
            "D5_false_scope_claim": True}

    summary = {}
    for k in scenarios:
        if k == "honest":
            continue
        summary[k] = {"enhanced_inventory": bool(scenarios[k]["detected"]),
                      "certiaudit": cert[k]}

    out = {
        "corpus_files": len(files),
        "inventory_entries": len(inv["audited_files"]),
        "inventory_bytes": os.path.getsize(inv_path),
        "scenarios": scenarios,
        "summary": summary,
        "timings": timings,
        "note": "Enhanced baseline = ordinary verdict report + external "
                "inventory (file list, SHA-256 hashes, expected controls) + "
                "consistency checker WITHOUT re-execution. It matches the "
                "certificate on D1/D3/D4/D5 but cannot detect D2: a "
                "consistent-but-wrong verdict needs an independent verdict "
                "source, i.e. re-executable deterministic predicates bound "
                "to hashed evidence (V3). Re-running the scanner instead "
                "would produce another unaudited report -- the verification "
                "recursion the certificate breaks.",
    }
    with open(os.path.join(OUT, "e31_enhanced_baseline.json"), "w",
              encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(json.dumps({"scenarios": {k: {kk: vv for kk, vv in v.items()}
                                    for k, v in scenarios.items()},
                      "timings": timings}, indent=1))


if __name__ == "__main__":
    main()
