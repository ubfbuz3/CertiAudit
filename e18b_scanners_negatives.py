# -*- coding: utf-8 -*-
"""E18b: run trivy / kubescape / checkov on the SAME negative corpus
(dev 99 + held-out 224 = 323 files) for a fair same-set FPR comparison."""
import os, sys, json, shutil, time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
NEG_DEV = os.path.join(OUT, "negative_set")
NEG_HELD = os.path.join(OUT, "negative_set_heldout")
CORPUS = os.path.join(OUT, "negative_corpus_v3")
KS = os.path.join(ROOT, "tools", "kubescape.exe")


def stage_corpus():
    if os.path.exists(CORPUS):
        for f in os.listdir(CORPUS):
            os.remove(os.path.join(CORPUS, f))
    else:
        os.makedirs(CORPUS)
    n = 0
    for src in (NEG_DEV, NEG_HELD):
        tag = "dev" if src == NEG_DEV else "held"
        for dp, _, fs in os.walk(src):
            for f in fs:
                if not f.endswith(".yaml"):
                    continue
                rel = os.path.relpath(os.path.join(dp, f), src).replace("\\", "/")
                dst = os.path.join(CORPUS, "%s__%s" % (tag, rel.replace("/", "_")))
                shutil.copy2(os.path.join(dp, f), dst)
                n += 1
    return n


def run(cmd, timeout=3600):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       errors="replace", shell=False)
    return p.returncode, p.stdout, p.stderr


import subprocess


def main():
    n = stage_corpus()
    files = set()
    for dp, _, fs in os.walk(CORPUS):
        for f in fs:
            if f.endswith(".yaml"):
                files.add(f)
    print("[e18b] corpus: %d files (%d staged)" % (len(files), n))
    t0 = time.time()
    res = {"n_corpus": len(files)}

    # ---- trivy ----
    t_json = os.path.join(OUT, "e18b_trivy.json")
    trivy = os.path.join(ROOT, "tools", "trivy.exe")
    if not os.path.exists(trivy):
        trivy = os.path.join(ROOT, "tools", "trivy", "trivy.exe")
    rc, out, err = run([trivy, "config",
                        "--format", "json", "--skip-policy-update", "-q", CORPUS])
    open(t_json, "w", encoding="utf-8").write(out or err)
    flagged = set()
    try:
        data = json.load(open(t_json, encoding="utf-8"))
        for r in data.get("Results", []):
            tgt = os.path.basename((r.get("Target") or "").replace("\\", "/"))
            for m in r.get("Misconfigurations", []) or []:
                if m.get("Result") == "FAIL":
                    flagged.add(tgt)
    except Exception as e:
        print("trivy parse err:", e)
    res["trivy"] = {"flagged_files": len(flagged),
                    "fpr_pct": round(100 * len(flagged) / len(files), 2)}
    print("[e18b] trivy rc=%d: %d/%d = %.2f%%" % (rc, len(flagged), len(files),
          100 * len(flagged) / len(files)))

    # ---- kubescape (working invocation from kubescape_dirs.py) ----
    k_json = os.path.join(OUT, "e18b_kubescape.json")
    rc, out, err = run([KS, "scan", "framework", "allcontrols", CORPUS,
                        "--format", "json", "--format-version", "v2",
                        "--use-default", "--logger", "error"])
    open(k_json, "w", encoding="utf-8").write(out or err)
    flagged = set()
    try:
        data = json.load(open(k_json, encoding="utf-8"))
        for fw in data.get("results", []) or []:
            fn = fw.get("filename", "") or ""
            rid = (fw.get("resource_reference", {}) or {}).get("resourceID", "") or ""
            cand = os.path.basename(fn.replace("\\", "/")) if fn else \
                os.path.basename(rid.split(";")[-1].replace("\\", "/"))
            for r in fw.get("rulesResults", []) or []:
                failed = (r.get("ruleStatus") == "failed") or any(
                    (s.get("ruleStatus") == "failed")
                    for s in (r.get("ruleResponses") or []))
                if failed and cand:
                    flagged.add(cand)
                    break
    except Exception as e:
        print("kubescape parse err:", e)
    res["kubescape"] = {"flagged_files": len(flagged),
                        "fpr_pct": round(100 * len(flagged) / len(files), 2)}
    print("[e18b] kubescape rc=%d: %d/%d = %.2f%%" % (rc, len(flagged), len(files),
          100 * len(flagged) / len(files)))

    # ---- checkov ----
    c_json = os.path.join(OUT, "e18b_checkov.json")
    ck = os.path.join(os.path.dirname(sys.executable), "Scripts", "checkov.cmd")
    if not os.path.exists(ck):
        ck = "checkov.cmd"
    rc, out, err = run([ck, "-d", CORPUS, "-o", "json", "--framework",
                        "kubernetes", "--quiet"])
    open(c_json, "w", encoding="utf-8").write(out or err)
    flagged = set()
    try:
        text = out or err
        start = text.find("{")
        data = json.loads(text[start:])
        items = data if isinstance(data, list) else [data]
        for item in items:
            for fc in item.get("results", {}).get("failed_checks", []) or []:
                flagged.add(os.path.basename((fc.get("file_path") or "").replace("\\", "/")))
    except Exception as e:
        print("checkov parse err:", e)
    res["checkov"] = {"flagged_files": len(flagged),
                      "fpr_pct": round(100 * len(flagged) / len(files), 2)}
    print("[e18b] checkov rc=%d: %d/%d = %.2f%%" % (rc, len(flagged), len(files),
          100 * len(flagged) / len(files)))

    res["elapsed_s"] = round(time.time() - t0, 1)
    json.dump(res, open(os.path.join(OUT, "e18b_scanners.json"), "w",
                        encoding="utf-8"), indent=1)
    print("[e18b] saved e18b_scanners.json")


if __name__ == "__main__":
    main()
