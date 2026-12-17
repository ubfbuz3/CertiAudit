"""E25c — Trivy full-output mode (--include-non-failures) control experiment.

Reviewer finding: Trivy supports `--include-non-failures`, so the claim
"scanners cannot provide pass records" must be tested, not asserted.
Also answers: is a full-output scanner report an adequate substitute for a
coverage certificate?

Protocol:
 1. Parse the 559 MB full-mode trivy report (streaming) into per-file
    check/status records (PASS/FAIL).
 2. Verify FAIL-set == default-mode findings (detection unchanged).
 3. Coverage accounting against the oracle envelope: for each envelope
    file, expected controls = rules the oracle adjudicated for it; measure
    the fraction of expected controls trivy emits ANY record for.
    A full-output scanner report still states nothing about controls it
    has no check for --- there is no notchecked / out-of-scope ledger.
"""
import os
import sys
import json
from collections import defaultdict

import ijson

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
RAW = os.path.join(OUT, "raw")


def norm_target(t):
    t = t.replace("\\", "/")
    i = t.find("manifest/")
    return t[i + len("manifest/"):] if i >= 0 else t


def main():
    full_path = os.path.join(RAW, "trivy_fullmode.json")

    # ---- 1. stream-parse full-mode report ---------------------------------
    # NOTE: trivy can emit the SAME check multiple times per file with
    # different statuses (per evaluation context). Keep a status SET per
    # (file, check); a check counts as FAIL iff any record is FAIL.
    rec = defaultdict(set)   # file -> {check_id with ANY record (FAIL/PASS)}
    fail_only = defaultdict(set)  # file -> {check_id with >=1 FAIL record}
    n_items = 0
    with open(full_path, "rb") as f:
        for item in ijson.items(f, "Results.item"):
            n_items += 1
            tgt = norm_target(item.get("Target", ""))
            mis = item.get("Misconfigurations") or []
            for m in mis:
                cid = m.get("ID", "")
                st = m.get("Status", "")
                if cid and st in ("FAIL", "PASS"):
                    rec[tgt].add(cid)
                    if st == "FAIL":
                        fail_only[tgt].add(cid)
    print("[e25c] result items: %d; files with records: %d" % (n_items, len(rec)))

    # ---- 2. FAIL-set vs default mode ---------------------------------------
    default_fail = defaultdict(set)
    with open(os.path.join(OUT, "findings.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("scanner") == "trivy" and r.get("status") == "failed":
                fp = r["file"].replace("\\", "/")
                i = fp.find("manifest/")
                fp = fp[i + len("manifest/"):] if i >= 0 else fp
                default_fail[fp].add(r["check_id"])
    full_fail = {fp: cs for fp, cs in fail_only.items() if cs}
    diff_add = {fp for fp in default_fail if full_fail.get(fp, set()) != default_fail[fp]}
    diff_rem = {fp for fp in full_fail
                if fp not in default_fail and full_fail[fp]}
    print("[e25c] default-mode FAIL files: %d; full-mode FAIL files: %d" % (
        len(default_fail), sum(1 for s in full_fail.values() if s)))
    print("[e25c] FAIL-set mismatches: default-only %d, full-only %d" % (
        len(diff_add), len(diff_rem)))

    # ---- 3. coverage accounting vs oracle envelope -------------------------
    e2 = json.load(open(os.path.join(OUT, "e2_differential.json"), encoding="utf-8"))
    mapping = e2["mapping"]["trivy"]  # check_id -> {policy_dir: ...}

    env_full = defaultdict(list)  # file -> [(rule, policy_dir)]
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        fp = r["file"].replace("\\", "/")
        i = fp.find("manifest/")
        if i < 0:
            continue
        fp = fp[i + len("manifest/"):]
        env_full[fp].append((r["rule"], r.get("policy_dir", "")))

    covered_fracs = []
    zero_files = 0
    rec_counts = []
    for fp, rp in env_full.items():
        checks = rec.get(fp, set())
        rec_counts.append(len(checks))
        pols_with_record = set()
        for c in checks:
            pols_with_record.update(mapping.get(c, {}).keys())
        cov = sum(1 for _, pd in rp if pd in pols_with_record)
        n = len(rp)
        covered_fracs.append(cov / n if n else None)
        if cov == 0:
            zero_files += 1
    vals = [v for v in covered_fracs if v is not None]
    avg_cov = sum(vals) / len(vals) if vals else 0
    print("[e25c] envelope files: %d" % len(vals))
    print("[e25c] expected controls covered by any trivy record: mean %.1f%%" % (100 * avg_cov))
    print("[e25c] files with 0%% of expected controls covered: %d (%.1f%%)" % (
        zero_files, 100 * zero_files / len(vals)))
    print("[e25c] trivy records per file: mean %.1f (max %d)" % (
        sum(rec_counts) / len(rec_counts), max(rec_counts)))

    out = {
        "fullmode_report_mb": round(os.path.getsize(full_path) / 1e6, 1),
        "files_with_records": len(rec),
        "fail_files_default": len(default_fail),
        "fail_files_fullmode": sum(1 for s in full_fail.values() if s),
        "fail_mismatch_default_only": len(diff_add),
        "fail_mismatch_fullmode_only": len(diff_rem),
        "envelope_files": len(vals),
        "mean_expected_control_coverage": round(avg_cov, 4),
        "files_zero_coverage": zero_files,
        "mean_trivy_records_per_file": round(sum(rec_counts) / len(rec_counts), 1),
    }
    with open(os.path.join(OUT, "e25c_trivy_fullmode.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("[e25c] saved e25c_trivy_fullmode.json")


if __name__ == "__main__":
    main()
