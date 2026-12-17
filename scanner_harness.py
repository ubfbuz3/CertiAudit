"""CertiAudit scanner harness — deterministic batch execution of K8s config scanners.

Every scanner is invoked with JSON output; results are normalised to a common
per-file finding record. No AI components; pure subprocess orchestration.
"""
import json
import os
import subprocess
import sys
import tempfile
import shutil
import gzip
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
BIN = {
    "kube-score": os.path.join(TOOLS, "kube-score.exe"),
    "kubescape": os.path.join(TOOLS, "kubescape.exe"),
    "opa": os.path.join(TOOLS, "opa.exe"),
}


def _run(cmd, timeout=600, cwd=None):
    """Run command, return (returncode, stdout, stderr)."""
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       errors="replace", cwd=cwd, shell=False)
    return p.returncode, p.stdout, p.stderr


# ---------------------------------------------------------------- kube-score
def scan_kube_score(files, timeout=900):
    """kube-score FILE... — chunked; outputs JSON per invocation."""
    results = []  # list of {file, checks:[{check_id, name, grade, comment, ...}]}
    CHUNK = 150
    for i in range(0, len(files), CHUNK):
        chunk = files[i:i + CHUNK]
        cmd = [BIN["kube-score"], "score", "--output-format", "json"] + chunk
        try:
            rc, out, err = _run(cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            continue
        try:
            data = json.loads(out)
        except Exception:
            continue
        for item in data:
            fp = item.get("object_name", "")
            file_name = item.get("type_meta", {}).get("kind", ""), item.get("object_name", "")
            # kube-score JSON: list of {type_meta, object_name, namespace, checks[], comments?}
            for chk in item.get("checks", []):
                results.append({
                    "scanner": "kube-score",
                    "file": _resolve_file(chunk, item),
                    "check_id": chk.get("check", {}).get("id", ""),
                    "check_name": chk.get("check", {}).get("name", ""),
                    "grade": chk.get("grade", ""),
                    "severity": {"CRITICAL": "critical", "WARNING": "warning", "ANY": "info"}.get(chk.get("grade", ""), "info"),
                })
            for cm in item.get("comments", []):
                pass  # comments only appear with --verbose-output
    return results


def _resolve_file(chunk, item):
    """kube-score JSON lacks the source file path directly; map via object name+kind+namespace collected per file by pre-parse."""
    return item.get("_source_file", "")


# We need per-file attribution: kube-score scores each manifest doc. Batch mode
# loses file provenance, so we fall back to per-file invocation for kube-score
# (it is a fast single-binary, ~40ms per file).
def scan_kube_score_perfile(files, timeout=300, workers=8):
    def one(fp):
        cmd = [BIN["kube-score"], "score", "--output-format", "json", fp]
        try:
            rc, out, err = _run(cmd, timeout=timeout)
        except Exception:
            return []
        try:
            data = json.loads(out) or []
        except Exception:
            return []
        if isinstance(data, dict):
            data = [data]
        recs = []
        for item in data:
            if not isinstance(item, dict):
                continue
            for chk in item.get("checks", []) or []:
                recs.append({
                    "scanner": "kube-score",
                    "file": fp,
                    "check_id": chk.get("check", {}).get("id", ""),
                    "check_name": chk.get("check", {}).get("name", ""),
                    "grade": chk.get("grade", ""),
                    "msg": "",
                })
        return recs
    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for part in ex.map(one, files):
            results.extend(part)
    return results


# ---------------------------------------------------------------- kube-linter
def scan_kube_linter(dir_path, out_json):
    exe = os.path.join(TOOLS, "kube-linter.exe")
    if not os.path.exists(exe):
        exe = os.path.join(TOOLS, "kube-linter", "kube-linter.exe")
    cmd = [exe, "lint", dir_path, "--format", "json"]
    rc, out, err = _run(cmd, timeout=1800)
    open(out_json, "w", encoding="utf-8").write(out or err)
    return rc


# ---------------------------------------------------------------- checkov
def scan_checkov(dir_path, out_json):
    ck = os.path.join(os.path.dirname(sys.executable), "Scripts", "checkov.cmd")
    if not os.path.exists(ck):
        ck = "checkov.cmd"
    cmd = [ck, "-d", dir_path, "-o", "json", "--framework", "kubernetes", "--quiet"]
    rc, out, err = _run(cmd, timeout=3600)
    # checkov may print summary noise; locate the JSON array
    text = out or err
    start = text.find('[\n  {')
    if start == -1:
        start = text.find('[{')
    open(out_json, "w", encoding="utf-8").write(text[start:] if start >= 0 else text)
    return rc


# ---------------------------------------------------------------- kubescape
def scan_kubescape(dir_path, out_json):
    cmd = [BIN["kubescape"], "scan", "framework", "allcontrols", dir_path,
           "--format", "json", "--format-version", "v2", "--use-default", "--skip-init-query-update"]
    rc, out, err = _run(cmd, timeout=3600)
    open(out_json, "w", encoding="utf-8").write(out or err)
    return rc


# ---------------------------------------------------------------- trivy
def scan_trivy(dir_path, out_json):
    exe = os.path.join(TOOLS, "trivy.exe")
    if not os.path.exists(exe):
        # unzip if needed
        z = os.path.join(TOOLS, "trivy.zip")
        if os.path.exists(z):
            with __import__("zipfile").ZipFile(z) as zf:
                zf.extractall(os.path.join(TOOLS, "trivy"))
            exe = os.path.join(TOOLS, "trivy", "trivy.exe")
    cmd = [exe, "config", "--format", "json", "--skip-policy-update", "-q", dir_path]
    rc, out, err = _run(cmd, timeout=3600)
    open(out_json, "w", encoding="utf-8").write(out or err)
    return rc


# ---------------------------------------------------------------- datree
def scan_datree(dir_path, out_json):
    z = os.path.join(TOOLS, "datree.zip")
    exe = os.path.join(TOOLS, "datree", "datree.exe")
    if not os.path.exists(exe) and os.path.exists(z):
        with __import__("zipfile").ZipFile(z) as zf:
            zf.extractall(os.path.join(TOOLS, "datree"))
    cmd = [exe, "test", dir_path, "--output", "json"]
    rc, out, err = _run(cmd, timeout=3600)
    open(out_json, "w", encoding="utf-8").write(out or err)
    return rc


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("scanner", choices=["kube-score", "kube-linter", "checkov", "kubescape", "trivy", "datree"])
    ap.add_argument("target")
    ap.add_argument("out_json")
    ap.add_argument("--perfile", action="store_true")
    args = ap.parse_args()
    if args.scanner == "kube-score":
        files = []
        for dirpath, _, names in os.walk(args.target):
            for n in names:
                if n.endswith((".yaml", ".yml")):
                    files.append(os.path.join(dirpath, n))
        recs = scan_kube_score_perfile(files) if args.perfile else scan_kube_score(files)
        json.dump(recs, open(args.out_json, "w", encoding="utf-8"), indent=1)
        print("[kube-score] findings:", len(recs))
    else:
        rc = {
            "kube-linter": scan_kube_linter,
            "checkov": scan_checkov,
            "kubescape": scan_kubescape,
            "trivy": scan_trivy,
            "datree": scan_datree,
        }[args.scanner](args.target, args.out_json)
        print("[%s] rc=%s out=%s size=%d" % (args.scanner, rc, args.out_json,
              os.path.getsize(args.out_json) if os.path.exists(args.out_json) else 0))
