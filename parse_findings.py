"""Parse raw scanner JSON outputs into unified findings.jsonl.

Record: {scanner, file (bench-relative), check_id, check_name, severity, status(failed|passed)}
File normalization: extract the '.../manifest/<cat>/<policy>/<file>' portion.
"""
import os
import json
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RAW = os.path.join(ROOT, "results", "raw")
OUT = os.path.join(ROOT, "results")


def norm_path(p):
    if not p:
        return ""
    p = p.replace("\\", "/")
    i = p.find("eom26-benchmark/manifest/")
    if i >= 0:
        return p[i:]
    # kubescape may give uri=file://...
    p = p.replace("file:///", "").replace("file://", "")
    i = p.find("eom26-benchmark/manifest/")
    if i >= 0:
        return p[i:]
    return p


def iter_lines(records):
    with open(os.path.join(OUT, "findings.jsonl"), "a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def parse_trivy():
    t = json.load(open(os.path.join(RAW, "trivy.json"), encoding="utf-8"))
    recs = []
    for r in t.get("Results") or []:
        fp = norm_path(r.get("Target"))
        for m in r.get("Misconfigurations") or []:
            recs.append({"scanner": "trivy", "file": fp, "check_id": m.get("ID", ""),
                         "check_name": m.get("Title", ""), "severity": m.get("Severity", ""), "status": "failed"})
        for m in r.get("Misconfigurations") or []:
            pass
        # successes from summary are aggregate; per-check passes not listed -> skip passed
    return recs


def parse_kube_linter():
    d = json.load(open(os.path.join(RAW, "kube-linter.json"), encoding="utf-8"))
    cat = {}
    for c in d.get("Checks") or []:
        cat[c.get("name")] = c
    recs = []
    for rep in d.get("Reports") or []:
        fp = norm_path(((rep.get("Object") or {}).get("Metadata") or {}).get("FilePath"))
        chk = rep.get("Check", "")
        sev = ((cat.get(chk) or {}).get("Severity")) or ""
        recs.append({"scanner": "kube-linter", "file": fp, "check_id": chk,
                     "check_name": (cat.get(chk) or {}).get("Description", ""), "severity": str(sev), "status": "failed"})
    return recs


def parse_checkov_dirs():
    """Per-policy-dir checkov outputs (dict JSON with results.failed/passed_checks).

    checkov reports file_path relative to the -d scan root, so the policy
    directory is recovered from the output file name (category__policy-dir)."""
    import glob
    recs = []
    for fp_json in glob.glob(os.path.join(RAW, "checkov_dirs", "*.json")):
        if fp_json.endswith(".err"):
            continue
        try:
            d = json.load(open(fp_json, encoding="utf-8"))
        except Exception:
            continue
        stem = os.path.basename(fp_json)[:-5]  # strip .json
        parts = stem.split("__", 1)
        if len(parts) != 2:
            continue
        prefix = "eom26-benchmark/manifest/%s/%s" % (parts[0], parts[1])
        res = d.get("results") or {}
        for status, key in (("failed", "failed_checks"), ("passed", "passed_checks")):
            for c in res.get(key) or []:
                rel = (c.get("file_path") or "").replace("\\", "/").lstrip("/")
                recs.append({"scanner": "checkov", "file": "%s/%s" % (prefix, rel),
                             "check_id": c.get("check_id", ""), "check_name": c.get("check_name", ""),
                             "severity": str(c.get("severity") or ""), "status": status})
    return recs


def parse_kubescape_dirs():
    """Per-policy-dir kubescape v2 outputs; resourceID -> file via in-report resources table."""
    import glob
    recs = []
    for fp_json in glob.glob(os.path.join(RAW, "kubescape_dirs", "*.json")):
        if fp_json.endswith(".err"):
            continue
        try:
            d = json.load(open(fp_json, encoding="utf-8"))
        except Exception:
            continue
        rid2file = {}
        for r in d.get("resources") or []:
            rid = r.get("resourceID", "")
            sp = ((r.get("object") or {}).get("sourcePath")) or ""
            if rid and sp:
                sp = sp.split(":")[0].replace("\\", "/")
                if sp.startswith("manifest/"):
                    sp = "eom26-benchmark/" + sp
                rid2file[rid] = norm_path(sp)
        for res in d.get("results") or []:
            fp = rid2file.get(res.get("resourceID", ""), "")
            if not fp:
                continue
            for ctl in res.get("controls") or []:
                st = ((ctl.get("status") or {}).get("status")) or ""
                if st not in ("failed", "passed"):
                    continue
                recs.append({"scanner": "kubescape", "file": fp, "check_id": ctl.get("controlID", ""),
                             "check_name": ctl.get("name", ""), "severity": str(ctl.get("severity") or ""),
                             "status": st})
    return recs


def parse_checkov():
    raw = open(os.path.join(RAW, "checkov.json"), encoding="utf-8").read()
    start = raw.find('[\n  {')
    if start < 0:
        start = raw.find('[{')
    if start < 0:
        start = raw.find('{')
    data = json.loads(raw[start:])
    if isinstance(data, dict):
        data = [data]
    recs = []
    for block in data:
        res = (block.get("results") or {})
        for status, key in (("failed", "failed_checks"), ("passed", "passed_checks")):
            for c in res.get(key) or []:
                recs.append({"scanner": "checkov", "file": norm_path(c.get("file_path")),
                             "check_id": c.get("check_id", ""), "check_name": c.get("check_name", ""),
                             "severity": str(c.get("severity") or ""), "status": status})
    return recs


def parse_kubescape():
    raw = open(os.path.join(RAW, "kubescape.json"), encoding="utf-8").read()
    start = raw.find("{")
    d = json.loads(raw[start:])
    recs = []
    for res in d.get("results") or []:
        # find file path in the result object
        fp = norm_path(res.get("filePath") or res.get("uri") or res.get("file") or "")
        if not fp:
            obj = (res.get("object") or {})
            fp = norm_path((obj.get("filePath") or obj.get("uri") or ""))
        for ctl in res.get("controls") or []:
            st = ((ctl.get("status") or {}).get("status")) or ""
            recs.append({"scanner": "kubescape", "file": fp, "check_id": ctl.get("controlID", ""),
                         "check_name": ctl.get("name", ""), "severity": str(ctl.get("severity") or ""),
                         "status": "failed" if st in ("failed", "actionRequired") else ("passed" if st == "passed" else "other")})
    return recs


def parse_kube_score():
    recs = json.load(open(os.path.join(RAW, "kube-score.json"), encoding="utf-8"))
    for r in recs:
        r["file"] = norm_path(r.get("file"))
        g = r.get("grade")
        r["status"] = "failed" if (g in (0, 1, 7) and not r.get("skipped")) else "passed"
    return recs


def main():
    if os.path.exists(os.path.join(OUT, "findings.jsonl")):
        os.remove(os.path.join(OUT, "findings.jsonl"))
    total = 0
    parsers = [("trivy", parse_trivy), ("kube-linter", parse_kube_linter),
               ("checkov", parse_checkov_dirs), ("kubescape", parse_kubescape_dirs),
               ("kube-score", parse_kube_score)]
    for name, fn in parsers:
        path = os.path.join(RAW, "%s.json" % name)
        if not os.path.exists(path):
            print("[parse] missing %s raw output" % name)
            continue
        try:
            recs = fn()
        except Exception as e:
            print("[parse] %s FAIL %s" % (name, str(e)[:120]))
            continue
        iter_lines(recs)
        total += len(recs)
        from collections import Counter
        n_files = len(set(r["file"] for r in recs))
        print("[parse] %s: %d records, %d files, statuses=%s" % (name, len(recs), n_files,
              dict(Counter(r['status'] for r in recs))))
    print("[parse] total %d records" % total)


if __name__ == "__main__":
    main()
