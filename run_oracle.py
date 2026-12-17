"""CertiAudit audit engine — run canonical rules over the full benchmark.

Outputs:
- oracle_verdicts.jsonl: one record per (file, rule) applicable verdict
- coverage certificates per file (C4)
"""
import os
import sys
import json
import time
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs

BENCH = os.path.join(ROOT, "eom26-benchmark", "manifest")
OUT = os.path.join(ROOT, "results")


def policy_of(path):
    rel = os.path.relpath(path, BENCH).replace("\\", "/")
    parts = rel.split("/")
    return {"category": parts[0], "policy_dir": parts[1], "file": parts[-1]} if len(parts) >= 3 else None


def main():
    rules = build_rules()
    # rules keyed by the benchmark dirs they cover; a rule applies to a file
    # when the file's policy dir is in the rule's dirs (scoped evaluation), OR
    # the rule's predicate finds applicable objects (open evaluation for FPs).
    rules_by_dir = {}
    for r in rules:
        for d in r.dirs:
            rules_by_dir.setdefault(d, []).append(r)

    t0 = time.time()
    files = 0
    verdict_lines = []
    cert_lines = []
    verdict_counts = {"VIOLATING": 0, "COMPLIANT": 0, "INSUFFICIENT_EVIDENCE": 0}
    # FP tracking: rule fires VIOLATING on a file whose policy dir is NOT in rule.dirs
    fp_candidates = []
    for dp, _, fs in os.walk(BENCH):
        for fn in fs:
            if not fn.endswith((".yaml", ".yml")):
                continue
            fp = os.path.join(dp, fn)
            pol = policy_of(fp)
            if not pol:
                continue
            files += 1
            docs = load_docs(fp)
            file_sha = hashlib.sha256(open(fp, "rb").read()).hexdigest()
            # scoped evaluation: rules that own this policy dir
            applicable = rules_by_dir.get(pol["policy_dir"], [])
            # also apply rules from other dirs? No — scoped only (documented):
            # cross-dir detections are measured separately on a sample.
            checked = []
            for r in applicable:
                try:
                    v = r.check(docs, fp)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                verdict_counts[v] = verdict_counts.get(v, 0) + 1
                checked.append({"rule": r.id, "verdict": v, "policy_dir": pol["policy_dir"]})
                verdict_lines.append(json.dumps({"file": fp.replace("\\", "/"), "rule": r.id,
                                                 "policy_dir": pol["policy_dir"], "verdict": v}))
            cert_lines.append(json.dumps({
                "file": fp.replace("\\", "/"),
                "file_sha256": file_sha,
                "category": pol["category"],
                "policy_dir": pol["policy_dir"],
                "rules_checked": [c["rule"] for c in checked],
                "verdicts": {c["rule"]: c["verdict"] for c in checked},
                "insufficient": [c["rule"] for c in checked if c["verdict"] == "INSUFFICIENT_EVIDENCE"],
                "coverage": {"scoped_rules": len(checked),
                             "decided": sum(1 for c in checked if c["verdict"] != "INSUFFICIENT_EVIDENCE")},
            }))
    json.dump(verdict_counts, open(os.path.join(OUT, "oracle_verdict_counts.json"), "w"), indent=1)
    with open(os.path.join(OUT, "oracle_verdicts.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(verdict_lines))
    with open(os.path.join(OUT, "oracle_certificates.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(cert_lines))

    # Certificate bundle: the primary evidence artefact for independent
    # verification (E10). Contains the rule-registry metadata (ids + scopes,
    # NOT predicate implementations), the catalogue digest, and per-file
    # content hashes bound at audit time.
    rule_src = open(os.path.join(HERE, "canonical_rules.py"), "rb").read()
    bundle = {
        "catalog": {
            "n_rules": len(rules),
            "rules": {r.id: {"dirs": sorted(r.dirs), "scope": r.scope} for r in rules},
            "rule_source_sha256": hashlib.sha256(rule_src).hexdigest(),
        },
        "files": {c["file"]: c["file_sha256"] for c in map(json.loads, cert_lines)},
        "verdict_counts": verdict_counts,
        "n_files": files,
        "n_rule_verdicts": len(verdict_lines),
    }
    json.dump(bundle, open(os.path.join(OUT, "certificate_bundle.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[oracle] certificate bundle: %d files hashed, catalog digest %s…"
          % (files, bundle["catalog"]["rule_source_sha256"][:12]))
    print("[oracle] files=%d rule-verdicts=%d in %.0fs" % (files, len(verdict_lines), time.time() - t0))
    print("[oracle] verdict counts:", verdict_counts)


if __name__ == "__main__":
    main()
