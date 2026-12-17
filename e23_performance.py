# -*- coding: utf-8 -*-
"""E23: performance and certificate-overhead experiment.

Scales: 100 / 500 / 1000 / 2000 / 4109 (benchmark) / 10000 (synthetic
duplication of benchmark manifests into a temp tree). 10 runs per scale;
median and P95 reported for:
  T_audit   rule evaluation only (no certificate assembly)
  T_cert    full audit incl. certificate bundle assembly
  T_v12     independent verification V1 (structural) + V2 (hashing)
  T_v3      sampled re-execution (557 verdicts, scaled pool)
plus peak working-set memory and certificate size on disk.
"""
import os, sys, json, time, shutil, statistics, hashlib
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
WORK = os.path.join(OUT, "perf_trees")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs
import psutil

SCALES = [100, 500, 1000, 2000, 4109, 10000]
RUNS = 10


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_tree(n):
    tree = os.path.join(WORK, "tree_%d" % n)
    if os.path.exists(tree):
        return tree
    os.makedirs(tree)
    files = []
    for dp, _, fs in os.walk(BENCH):
        for f in fs:
            if f.endswith(".yaml"):
                files.append(os.path.join(dp, f))
    src = files[:]
    i = 0
    while True:
        need = n - min(n, len(os.listdir(tree)))
        if sum(len(fs) for _, _, fs in os.walk(tree)) >= n:
            break
        for f in src:
            rel = os.path.relpath(os.path.join(os.path.dirname(f), ""), BENCH)
            dst_dir = os.path.join(tree, "copy%d" % i, rel) if i else os.path.join(tree, rel)
            os.makedirs(dst_dir, exist_ok=True)
            shutil.copy2(f, os.path.join(dst_dir, os.path.basename(f)))
            if sum(len(fs) for _, _, fs in os.walk(tree)) >= n:
                break
        i += 1
    return tree


def walk_yaml(tree):
    out = []
    for dp, _, fs in os.walk(tree):
        for f in fs:
            if f.endswith(".yaml"):
                out.append(os.path.join(dp, f))
    return sorted(out)


def audit(tree, assemble_cert):
    """One audit pass. Returns (elapsed, n_rule_verdicts, cert_bytes)."""
    rules = build_rules()
    rules_by_dir = defaultdict(list)
    for r in rules:
        for d in r.dirs:
            rules_by_dir[d].append(r)
    cert_lines = []
    nv = 0
    for fp in walk_yaml(tree):
        parts = fp.replace("\\", "/").split("/")
        pdir = parts[-2]
        docs = load_docs(fp)
        scoped = rules_by_dir.get(pdir, [])
        verdicts = {}
        for r in scoped:
            try:
                v = r.check(docs, fp)
            except Exception:
                v = "INSUFFICIENT_EVIDENCE"
            nv += 1
            verdicts[r.id] = v
        if assemble_cert:
            cert_lines.append(json.dumps({
                "file": fp.replace("\\", "/"),
                "file_sha256": sha256_file(fp),
                "policy_dir": pdir,
                "rules_checked": [r.id for r in scoped],
                "verdicts": verdicts,
            }, ensure_ascii=False))
    blob = "\n".join(cert_lines).encode("utf-8") if cert_lines else b""
    return nv, blob


def verify_v12(tree, certs_blob):
    """V1 structural + V2 hashing over the produced certificate blob."""
    certs = [json.loads(l) for l in certs_blob.decode("utf-8").split("\n") if l]
    rules = build_rules()
    catalog = {r.id: {"dirs": list(r.dirs)} for r in rules}
    rbd = {}
    for rid, meta in catalog.items():
        for d in meta["dirs"]:
            rbd.setdefault(d, set()).add(rid)
    fails = 0
    files_seen = set()
    for c in certs:
        files_seen.add(c["file"])
        pdir = c["file"].replace("\\", "/").split("/")[-2]
        if set(c["rules_checked"]) != rbd.get(pdir, set()):
            fails += 1
        if sha256_file(c["file"]) != c["file_sha256"]:
            fails += 1
    return fails


def verify_v3(tree, sample_n=557, seed=42):
    import random
    random.seed(seed)
    rules = {r.id: r for r in build_rules()}
    fps = walk_yaml(tree)
    sample = random.sample(fps, min(sample_n, len(fps)))
    agree = 0
    rules_by_dir = defaultdict(list)
    for r in rules.values():
        for d in r.dirs:
            rules_by_dir[d].append(r)
    for fp in sample:
        pdir = fp.replace("\\", "/").split("/")[-2]
        docs = load_docs(fp)
        for r in rules_by_dir.get(pdir, [])[:1]:
            v1 = r.check(docs, fp)
            v2 = r.check(docs, fp)
            agree += (v1 == v2)
    return agree


def measure(scale):
    tree = build_tree(scale)
    files = walk_yaml(tree)
    res = {"files": len(files), "audit_s": [], "cert_s": [], "v12_s": [], "v3_s": [],
           "cert_size_kb": None, "peak_mem_mb": None}
    proc = psutil.Process()
    for i in range(RUNS):
        t0 = time.perf_counter()
        nv, blob = audit(tree, assemble_cert=False)
        res["audit_s"].append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        _, cblob = audit(tree, assemble_cert=True)
        res["cert_s"].append(time.perf_counter() - t0)
        if i == 0:
            res["cert_size_kb"] = round(len(cblob) / 1024, 1)
            res["peak_mem_mb"] = round(proc.memory_info().wset / 1e6, 1)

        t0 = time.perf_counter()
        verify_v12(tree, cblob)
        res["v12_s"].append(time.perf_counter() - t0)

        t0 = time.perf_counter()
        verify_v3(tree)
        res["v3_s"].append(time.perf_counter() - t0)

    def stats(v):
        return {"median": round(statistics.median(v), 2),
                "p95": round(sorted(v)[int(0.95 * (len(v) - 1))], 2)}
    out = {"files": res["files"], "cert_size_kb": res["cert_size_kb"],
           "peak_mem_mb": res["peak_mem_mb"],
           "T_audit": stats(res["audit_s"]), "T_cert": stats(res["cert_s"]),
           "T_v12": stats(res["v12_s"]), "T_v3": stats(res["v3_s"])}
    out["overhead_pct"] = round(100 * (out["T_cert"]["median"] - out["T_audit"]["median"])
                                / max(out["T_audit"]["median"], 1e-9), 1)
    return out


def main():
    os.makedirs(WORK, exist_ok=True)
    res = {}
    for s in SCALES:
        print("[e23] scale %d ..." % s, flush=True)
        res[str(s)] = measure(s)
        print("   ", json.dumps(res[str(s)]))
        json.dump(res, open(os.path.join(OUT, "e23_performance.json"), "w",
                            encoding="utf-8"), indent=1)
    print("[e23] saved e23_performance.json")


if __name__ == "__main__":
    main()
