"""Kubescape per-policy-dir scan — enables policy-level attribution (Eom26 recall@policy)."""
import os
import sys
import json
import time
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
OUT = os.path.join(ROOT, "results", "raw", "kubescape_dirs")
os.makedirs(OUT, exist_ok=True)

KS = os.path.join(ROOT, "tools", "kubescape.exe")


def log(m):
    print("[ks-dirs %s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)


def main():
    inv = json.load(open(os.path.join(ROOT, "results", "benchmark_inventory.json"), encoding="utf-8"))
    t_all = time.time()
    done = 0
    for row in inv:
        cat, pol = row["category"], row["policy_dir"]
        key = "%s__%s" % (cat, pol)
        outp = os.path.join(OUT, key + ".json")
        if os.path.exists(outp) and os.path.getsize(outp) > 1000:
            done += 1
            continue
        d = os.path.join(BENCH, cat, pol)
        if not os.path.isdir(d) or row["n_files"] == 0:
            continue
        try:
            p = subprocess.run([KS, "scan", "framework", "allcontrols", d,
                                "--format", "json", "--format-version", "v2", "--use-default",
                                "--logger", "error"],
                               capture_output=True, text=True, timeout=300, errors="replace")
            if p.returncode == 0 and p.stdout.strip():
                open(outp, "w", encoding="utf-8").write(p.stdout)
            else:
                open(outp + ".err", "w", encoding="utf-8").write((p.stderr or "")[:2000])
                log("ERR %s rc=%s" % (key, p.returncode))
        except Exception as e:
            log("EXC %s %s" % (key, str(e)[:80]))
        done += 1
        if done % 20 == 0:
            log("progress %d/%d (%.0fs elapsed)" % (done, len(inv), time.time() - t_all))
    log("ALL DONE %d dirs in %.0fs" % (done, time.time() - t_all))


if __name__ == "__main__":
    main()
