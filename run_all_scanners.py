"""Run all 6 scanners over the full benchmark tree, sequentially, saving raw JSON."""
import os
import sys
import time
import json

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import scanner_harness as H

BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
RAW = os.path.join(ROOT, "results", "raw")
os.makedirs(RAW, exist_ok=True)


def log(msg):
    print("[orchestrator %s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def count_yaml(path):
    n = 0
    for dp, _, fs in os.walk(path):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                n += 1
    return n


def main():
    n = count_yaml(BENCH)
    log("benchmark yaml files: %d" % n)

    # 1. trivy
    log("starting trivy ...")
    t0 = time.time()
    try:
        rc = H.scan_trivy(BENCH, os.path.join(RAW, "trivy.json"))
        log("trivy done rc=%s in %.0fs, size=%.1fMB" % (rc, time.time() - t0, os.path.getsize(os.path.join(RAW, 'trivy.json')) / 1e6))
    except Exception as e:
        log("trivy FAIL %s" % e)

    # 2. kube-linter
    log("starting kube-linter ...")
    t0 = time.time()
    try:
        rc = H.scan_kube_linter(BENCH, os.path.join(RAW, "kube-linter.json"))
        log("kube-linter done rc=%s in %.0fs, size=%.1fMB" % (rc, time.time() - t0, os.path.getsize(os.path.join(RAW, 'kube-linter.json')) / 1e6))
    except Exception as e:
        log("kube-linter FAIL %s" % e)

    # 3. datree
    log("starting datree ...")
    t0 = time.time()
    try:
        rc = H.scan_datree(BENCH, os.path.join(RAW, "datree.json"))
        log("datree done rc=%s in %.0fs, size=%.1fMB" % (rc, time.time() - t0, os.path.getsize(os.path.join(RAW, 'datree.json')) / 1e6))
    except Exception as e:
        log("datree FAIL %s" % e)

    # 4. checkov
    log("starting checkov ...")
    t0 = time.time()
    try:
        rc = H.scan_checkov(BENCH, os.path.join(RAW, "checkov.json"))
        log("checkov done rc=%s in %.0fs, size=%.1fMB" % (rc, time.time() - t0, os.path.getsize(os.path.join(RAW, 'checkov.json')) / 1e6))
    except Exception as e:
        log("checkov FAIL %s" % e)

    # 5. kube-score (per-file parallel)
    log("starting kube-score (per-file) ...")
    t0 = time.time()
    files = []
    for dp, _, fs in os.walk(BENCH):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                files.append(os.path.join(dp, f))
    recs = H.scan_kube_score_perfile(files, workers=12)
    json.dump(recs, open(os.path.join(RAW, "kube-score.json"), "w"), indent=1)
    log("kube-score done in %.0fs, findings=%d" % (time.time() - t0, len(recs)))

    # 6. kubescape (heaviest last)
    log("starting kubescape ...")
    t0 = time.time()
    try:
        rc = H.scan_kubescape(BENCH, os.path.join(RAW, "kubescape.json"))
        log("kubescape done rc=%s in %.0fs, size=%.1fMB" % (rc, time.time() - t0, os.path.getsize(os.path.join(RAW, 'kubescape.json')) / 1e6))
    except Exception as e:
        log("kubescape FAIL %s" % e)

    log("ALL SCANNERS DONE")


if __name__ == "__main__":
    main()
