"""Second wave: checkov full, kube-score per-file, kubescape full."""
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
    print("[wave2 %s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def main():
    files = []
    for dp, _, fs in os.walk(BENCH):
        for f in fs:
            if f.endswith((".yaml", ".yml")):
                files.append(os.path.join(dp, f))
    log("files: %d" % len(files))

    log("starting kube-score per-file (12 workers) ...")
    t0 = time.time()
    recs = H.scan_kube_score_perfile(files, workers=12)
    json.dump(recs, open(os.path.join(RAW, "kube-score.json"), "w"), indent=1)
    log("kube-score done in %.0fs, findings=%d" % (time.time() - t0, len(recs)))

    log("starting checkov full ...")
    t0 = time.time()
    try:
        rc = H.scan_checkov(BENCH, os.path.join(RAW, "checkov.json"))
        log("checkov done rc=%s in %.0fs size=%.1fMB" % (rc, time.time() - t0,
            os.path.getsize(os.path.join(RAW, 'checkov.json')) / 1e6))
    except Exception as e:
        log("checkov FAIL %s" % e)

    log("starting kubescape full ...")
    t0 = time.time()
    try:
        rc = H.scan_kubescape(BENCH, os.path.join(RAW, "kubescape.json"))
        log("kubescape done rc=%s in %.0fs size=%.1fMB" % (rc, time.time() - t0,
            os.path.getsize(os.path.join(RAW, 'kubescape.json')) / 1e6))
    except Exception as e:
        log("kubescape FAIL %s" % e)

    log("WAVE2 DONE")


if __name__ == "__main__":
    main()
