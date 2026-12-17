# -*- coding: utf-8 -*-
"""E22: external real-world configuration corpus (review round 3, E4).

Harvests Kubernetes manifests from shallow-cloned open-source projects
(no Eom26 benchmark content), deduplicates by content hash, and runs the
frozen oracle in two label-free modes that reflect real-world usage:

  Mode A (content-driven): the full 113-rule catalogue applied to every
  manifest by predicate applicability only --- the blind mode of E9/E14.
  Mode B (analyst-specified): a designated control subset, as when an
  auditor scopes an engagement to selected control families.

No directory routing is possible: external files have no policy labels, so
attribution defaults to the rule registry metadata.
"""
import os, sys, json, hashlib, time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
REPOS = os.path.join(ROOT, "external-corpus", "repos")
CORPUS = os.path.join(ROOT, "external-corpus", "corpus")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs


def harvest():
    os.makedirs(CORPUS, exist_ok=True)
    seen = set()
    n_files, n_objs = 0, 0
    per_repo = Counter()
    import yaml
    for repo in sorted(os.listdir(REPOS)):
        rpath = os.path.join(REPOS, repo)
        if not os.path.isdir(rpath):
            continue
        for dp, _, fs in os.walk(rpath):
            if ".git" in dp:
                continue
            for f in fs:
                if not f.endswith((".yaml", ".yml")):
                    continue
                fp = os.path.join(dp, f)
                try:
                    text = open(fp, encoding="utf-8", errors="replace").read()
                except Exception:
                    continue
                if "{{" in text:   # helm/untemplated
                    continue
                docs = []
                try:
                    for d in yaml.safe_load_all(text):
                        if isinstance(d, dict) and d.get("apiVersion") and d.get("kind"):
                            docs.append(d)
                except Exception:
                    continue
                if not docs:
                    continue
                h = hashlib.sha256(text.encode("utf-8")).hexdigest()
                if h in seen:
                    continue
                seen.add(h)
                name = "%s__%s" % (repo.split("_")[0][:12], hashlib.sha1(fp.encode()).hexdigest()[:10] + ".yaml")
                with open(os.path.join(CORPUS, name), "w", encoding="utf-8", newline="\n") as g:
                    g.write(text)
                n_files += 1
                n_objs += len(docs)
                per_repo[repo.split("_")[0]] += 1
    return n_files, n_objs, per_repo


ANALYST_CONTROLS = None  # built from rule categories below


def main():
    t0 = time.time()
    n_files, n_objs, per_repo = harvest()
    print("[e22] corpus: %d files, %d objects from %d repos" % (n_files, n_objs, len(per_repo)))
    print("[e22] per-repo:", dict(per_repo.most_common()))

    rules = build_rules()
    # analyst-specified subset: workload/validation/isolation/confidential
    # families (engagement-scoped auditing of pod-bearing objects)
    mode_b = [r for r in rules if r.category in ("validation", "isolation", "confidential")]
    res = {"n_files": n_files, "n_objects": n_objs, "n_repos": len(per_repo),
           "per_repo": dict(per_repo.most_common()), "elapsed_harvest_s": round(time.time() - t0, 1)}

    corpus_files = sorted(os.listdir(CORPUS))
    # benchmark overlap check: no shared content hashes (dedup already ensures within-corpus)
    bench_hashes = set()
    for dp, _, fs in os.walk(os.path.join(ROOT, "eom26-benchmark", "manifest")):
        for f in fs:
            if f.endswith(".yaml"):
                bench_hashes.add(hashlib.sha256(open(os.path.join(dp, f), "rb").read()).hexdigest())
    overlap = sum(1 for f in corpus_files
                  if hashlib.sha256(open(os.path.join(CORPUS, f), "rb").read()).hexdigest() in bench_hashes)
    res["benchmark_content_overlap"] = overlap
    print("[e22] benchmark content overlap:", overlap)

    for mode, rule_set in (("A_content_driven", rules), ("B_analyst_scoped", mode_b)):
        verdicts = Counter()
        firing = Counter()
        files_v = Counter()
        n_eval = 0
        for f in corpus_files:
            fp = os.path.join(CORPUS, f)
            docs = load_docs(fp)
            file_v = "COMPLIANT"
            vs = []
            for r in rule_set:
                try:
                    v = r.check(docs, fp)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                vs.append(v)
                verdicts[v] += 1
                n_eval += 1
                if v == "VIOLATING":
                    firing[r.id] += 1
                    file_v = "VIOLATING"
            if file_v == "COMPLIANT" and any(x == "INSUFFICIENT_EVIDENCE" for x in vs):
                file_v = "PARTIAL" if any(x == "COMPLIANT" for x in vs) else "INSUFFICIENT_EVIDENCE"
            files_v[file_v] += 1
        res[mode] = {
            "n_rules": len(rule_set), "n_rule_verdicts": n_eval,
            "rule_verdicts": dict(verdicts),
            "file_outcome": dict(files_v),
            "top_firing_rules": dict(firing.most_common(12)),
        }
        print("[e22] mode %s: %d rule-verdicts, file outcomes %s"
              % (mode, n_eval, dict(files_v)))
        print("      top firing:", dict(firing.most_common(8)))

    res["elapsed_s"] = round(time.time() - t0, 1)
    json.dump(res, open(os.path.join(OUT, "e22_external.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[e22] saved e22_external.json")


if __name__ == "__main__":
    main()
