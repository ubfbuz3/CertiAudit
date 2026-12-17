"""Checkov per-policy-dir scan — avoids the 22GB memory blow-up of a full-tree run."""
import os
import sys
import json
import time
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
OUT = os.path.join(ROOT, "results", "raw", "checkov_dirs")
os.makedirs(OUT, exist_ok=True)

CK = os.path.join(os.path.dirname(sys.executable), "Scripts", "checkov.cmd")
if not os.path.exists(CK):
    CK = "checkov.cmd"


def log(m):
    print("[ck-dirs %s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)


def main():
    inv = json.load(open(os.path.join(ROOT, "results", "benchmark_inventory.json"), encoding="utf-8"))
    t_all = time.time()
    done = 0
    skipped = 0
    for row in inv:
        cat, pol = row["category"], row["policy_dir"]
        key = "%s__%s" % (cat, pol)
        outp = os.path.join(OUT, key + ".json")
        if os.path.exists(outp) and os.path.getsize(outp) > 100:
            done += 1
            skipped += 1
            continue
        d = os.path.join(BENCH, cat, pol)
        if not os.path.isdir(d) or row["n_files"] == 0:
            continue
        try:
            p = subprocess.run([CK, "-d", d, "-o", "json", "--framework", "kubernetes", "--quiet"],
                               capture_output=True, text=True, timeout=600, errors="replace")
            text = p.stdout or ""
            ok = False
            body = ""
            if text.strip():
                try:
                    obj = json.loads(text)
                    if isinstance(obj, dict) and "results" in obj:
                        ok = True
                        body = text
                except Exception:
                    ok = False
            if ok:
                open(outp, "w", encoding="utf-8").write(body)
            else:
                open(outp + ".err", "w", encoding="utf-8").write((p.stdout or p.stderr or "")[:2000])
                log("ERR %s rc=%s" % (key, p.returncode))
        except Exception as e:
            log("EXC %s %s" % (key, str(e)[:80]))
        done += 1
        if done % 20 == 0:
            log("progress %d/%d (%.0fs elapsed)" % (done, len(inv), time.time() - t_all))
    log("ALL DONE %d dirs (%d resumed) in %.0fs" % (done, skipped, time.time() - t_all))


if __name__ == "__main__":
    main()
