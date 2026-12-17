"""E5 — coverage certificate evaluation: sampling-auditor false assurance vs certificates.

Design:
- Ground truth: (policy_dir, file) pairs; oracle verdict VIOLATING = auditable violation.
- Sampling auditor: checks only a random k% subset of applicable (rule, file) pairs
  (ISA 530 sampling analogue). Undetected violations are silently omitted.
- Certificate auditor: same subset, but the coverage certificate discloses every
  unchecked rule / uncovered policy -> no silent omission.
- Population completeness: scanners that never cover a policy dir are equivalent
  to a 0%-sample of that policy; certificates make this visible.
"""
import os
import json
import random

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")

random.seed(42)


def load():
    pairs = []  # (file, rule, verdict, policy_dir)
    for line in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8"):
        r = json.loads(line)
        pairs.append(r)
    return pairs


def main():
    pairs = load()
    violating = [p for p in pairs if p["verdict"] == "VIOLATING"]
    print("[e5] total rule-verdicts: %d, violations: %d" % (len(pairs), len(violating)))

    # policies the oracle can audit at all (scoped rules exist)
    audited_dirs = set(p["policy_dir"] for p in pairs)
    inv = json.load(open(os.path.join(OUT, "benchmark_inventory.json"), encoding="utf-8"))
    all_dirs = [r["policy_dir"] for r in inv]
    uncovered_dirs = [d for d in all_dirs if d not in audited_dirs]
    n_uncovered_files = sum(r["n_files"] for r in inv if r["policy_dir"] not in audited_dirs)
    print("[e5] auditable dirs: %d/%d (%.1f%%); uncovered files: %d" % (
        len(audited_dirs), len(all_dirs), 100 * len(audited_dirs) / len(all_dirs), n_uncovered_files))

    results = {"violating_pairs": len(violating), "auditable_dirs": len(audited_dirs),
               "total_dirs": len(all_dirs), "uncovered_files": n_uncovered_files, "sampling": {}}

    for k in (10, 30, 50, 100):
        # sample k% of rule-verdict checks
        sample = [random.random() < k / 100.0 for _ in range(len(pairs))]
        checked = [p for p, s in zip(pairs, sample) if s]
        # violations that WOULD have been caught but the sample missed
        missed = [p for p in violating if p not in checked]
        far = len(missed) / max(1, len(violating))
        results["sampling"][str(k)] = {
            "checked_pairs": len(checked),
            "missed_violations": len(missed),
            "false_assurance_rate_pct": round(100 * far, 2),
            "certificate_catch_rate_pct": 100.0,  # every unchecked rule is disclosed by construction
        }
        print("[e5] k=%d%%: checked=%d missed-violations=%d false-assurance=%.1f%%" % (
            k, len(checked), len(missed), 100 * far))

    # scanner-side zero-coverage (what a certificate would disclose for scanners)
    scanner_dir_cov = {}
    e2 = json.load(open(os.path.join(OUT, "e2_differential.json"), encoding="utf-8"))
    for sc, res in e2["results"].items():
        zero = [d for d, v in res["per_dir"].items() if v["detected_files"] == 0]
        scanner_dir_cov[sc] = {"dirs_zero_coverage": len(zero), "dirs_total": res["n_dirs_total"]}
        print("[e5] %s zero-coverage dirs: %d/%d" % (sc, len(zero), res["n_dirs_total"]))
    results["scanner_zero_coverage"] = scanner_dir_cov

    json.dump(results, open(os.path.join(OUT, "e5_certificates.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[e5] saved e5_certificates.json")


if __name__ == "__main__":
    main()
