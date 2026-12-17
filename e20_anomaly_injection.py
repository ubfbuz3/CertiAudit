# -*- coding: utf-8 -*-
"""E20: certificate anomaly-injection experiments.

Reviewer round 3, E2: systematically verify which anomalies the three
verification layers catch. Each anomaly type is injected into mutated
copies of the released artefacts (100 trials per type); the verifier's
V1/V2 checks are run on each mutated copy and the detection rate reported.

Additionally: V3 sampled re-execution detection probability at
k in {1, 5, 10, 25, 50, 100}% for m=20 consistently-recorded wrong
verdicts, with empirical rates (200 trials) compared against the exact
stratified hypergeometric detection probability.
"""
import os, sys, json, random, math, copy
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
SEED = 42

sys.path.insert(0, HERE)

random.seed(SEED)
BUNDLE = json.load(open(os.path.join(OUT, "certificate_bundle.json"), encoding="utf-8"))
CERTS = [json.loads(l) for l in open(os.path.join(OUT, "oracle_certificates.jsonl"), encoding="utf-8")]
RECORDS = [json.loads(l) for l in open(os.path.join(OUT, "oracle_verdicts.jsonl"), encoding="utf-8")]

DOMAIN = {"VIOLATING", "COMPLIANT", "INSUFFICIENT_EVIDENCE"}


def rule_ids_by_dir(catalog):
    m = {}
    for rid, meta in catalog.items():
        for d in meta["dirs"]:
            m.setdefault(d, set()).add(rid)
    return m


def v1_checks(bundle, certs, all_files=None, rule_source_sha=None):
    """Structural V1. all_files: the benchmark file inventory (optional).
    rule_source_sha: actual sha256 of the rule source on disk (optional)."""
    fails = []
    files = {c["file"] for c in certs}
    if len(files) != len(certs):
        fails.append("duplicate_certificates")
    if all_files is not None:
        missing = all_files - files
        extra = files - all_files
        if missing:
            fails.append("files_without_certificate")
        if extra:
            fails.append("certificates_for_nonexistent_files")
    catalog = bundle["catalog"]["rules"]
    rbd = rule_ids_by_dir(catalog)
    for c in certs:
        parts = c["file"].split("/")
        expected = rbd.get(parts[-2], set())
        if set(c["rules_checked"]) != expected:
            fails.append("rule_set_mismatch")
            break
    exercised = set()
    for c in certs:
        exercised.update(c["rules_checked"])
    if set(catalog) - exercised:
        fails.append("catalog_rules_never_exercised")
    if rule_source_sha is not None and \
            bundle["catalog"]["rule_source_sha256"] != rule_source_sha:
        fails.append("catalog_digest_mismatch")
    return fails


def v2_checks(bundle, certs, records, disk_hashes=None):
    """V2 without disk IO: disk_hashes maps file->actual sha256 (or None to skip)."""
    fails = []
    if disk_hashes is not None:
        for c in certs:
            if disk_hashes.get(c["file"]) != c.get("file_sha256"):
                fails.append("evidence_hash_mismatch")
                break
    rec_by_file = {}
    for r in records:
        rec_by_file.setdefault(r["file"], {})[r["rule"]] = r["verdict"]
    for r in records:
        if r["verdict"] not in DOMAIN:
            fails.append("verdict_outside_domain")
            break
    for c in certs:
        if rec_by_file.get(c["file"], {}) != c["verdicts"]:
            fails.append("records_diverge_from_certificate")
            break
    cnt = defaultdict(int)
    for r in records:
        cnt[r["verdict"]] += 1
    if dict(cnt) != bundle.get("verdict_counts"):
        fails.append("bundle_counts_mismatch")
    return fails


def trials(n, mutate, all_files=None, rule_source_sha=None):
    """Run n mutated copies; return detection rate for the injected anomaly."""
    det = 0
    for i in range(n):
        b, c, r, extra = mutate(i)
        f1 = v1_checks(b, c, all_files, rule_source_sha)
        f2 = v2_checks(b, c, r, extra.get("disk_hashes") if extra else None)
        if f1 or f2:
            det += 1
    return det / n


def main():
    res = {}
    random.seed(SEED)

    import hashlib
    def sha256_file(p):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    ALL_FILES = {c["file"] for c in CERTS}   # verifier receives this from the benchmark walk
    RULE_SHA = sha256_file(os.path.join(HERE, "canonical_rules.py"))

    def pick_file():
        return random.choice(CERTS)["file"]

    def pick_cert_with_rules(pool):
        return random.choice([x for x in pool if x["rules_checked"]])

    # 1. missing certificate
    def m1(i):
        victim = pick_file()
        return copy.deepcopy(BUNDLE), [c for c in CERTS if c["file"] != victim], \
            [r for r in RECORDS if r["file"] != victim], None
    res["missing_certificate"] = trials(100, m1, ALL_FILES, RULE_SHA)

    # 2. missing rule (rule removed from one certificate)
    def m2(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        cc = pick_cert_with_rules(c)
        victim = random.choice(cc["rules_checked"])
        cc["rules_checked"].remove(victim)
        return b, c, r, None
    res["missing_rule_in_certificate"] = trials(100, m2, ALL_FILES, RULE_SHA)

    # 3. added unknown rule
    def m3(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        cc = pick_cert_with_rules(c)
        others = set(BUNDLE["catalog"]["rules"]) - set(cc["rules_checked"])
        if others:
            cc["rules_checked"].append(random.choice(sorted(others)))
        return b, c, r, None
    res["added_unknown_rule"] = trials(100, m3, ALL_FILES, RULE_SHA)

    # 4. duplicate rule listed twice
    def m4(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        cc = pick_cert_with_rules(c)
        cc["rules_checked"].append(cc["rules_checked"][0])
        return b, c, r, None
    res["duplicate_rule"] = trials(100, m4, ALL_FILES, RULE_SHA)

    # 5. input file altered on disk
    def m5(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        victim = random.choice(c)
        hashes = {cc["file"]: cc["file_sha256"] for cc in c}
        hashes[victim["file"]] = "0" * 64
        return b, c, r, {"disk_hashes": hashes}
    res["input_file_altered"] = trials(100, m5, ALL_FILES, RULE_SHA)

    # 6. verdict record altered (certificate unchanged)
    def m6(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        rr = random.choice(r)
        rr["verdict"] = random.choice(sorted(DOMAIN - {rr["verdict"]}))
        return b, c, r, None
    res["verdict_record_altered"] = trials(100, m6, ALL_FILES, RULE_SHA)

    # 7. illegal verdict value
    def m7(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        rr = random.choice(r)
        rr["verdict"] = "PASS"
        return b, c, r, None
    res["illegal_verdict_value"] = trials(100, m7, ALL_FILES, RULE_SHA)

    # 8. consistent-but-wrong verdict (both record AND certificate flipped)
    def m8(i):
        b, c, r = copy.deepcopy(BUNDLE), copy.deepcopy(CERTS), copy.deepcopy(RECORDS)
        rr = random.choice(r)
        new = random.choice(sorted(DOMAIN - {rr["verdict"]}))
        rr["verdict"] = new
        for cc in c:
            if cc["file"] == rr["file"] and rr["rule"] in cc["verdicts"]:
                cc["verdicts"][rr["rule"]] = new
        cnt = defaultdict(int)
        for x in r:
            cnt[x["verdict"]] += 1
        b["verdict_counts"] = dict(cnt)   # attacker also fixes the counters
        return b, c, r, None
    res["consistent_wrong_verdict"] = trials(100, m8, ALL_FILES, RULE_SHA)

    # 9. unused registered rule (dead catalogue entry)
    def m9(i):
        b = copy.deepcopy(BUNDLE)
        c = copy.deepcopy(CERTS)
        r = copy.deepcopy(RECORDS)
        b["catalog"]["rules"]["dead_rule_xyz"] = {"dirs": ["no-such-policy-dir"], "scope": "static"}
        b["catalog"]["n_rules"] += 1
        return b, c, r, None
    res["unused_registered_rule"] = trials(100, m9, ALL_FILES, RULE_SHA)

    # 10. catalogue digest inconsistency
    def m10(i):
        b = copy.deepcopy(BUNDLE)
        b["catalog"]["rule_source_sha256"] = "1" * 64
        return b, copy.deepcopy(CERTS), copy.deepcopy(RECORDS), None
    res["catalog_digest_inconsistency"] = trials(100, m10, ALL_FILES, RULE_SHA)

    print("== anomaly detection rates (100 trials each)")
    for k, v in res.items():
        print("  %-32s %.0f%%" % (k, 100 * v))

    # ---------------- V3 sampled re-execution ----------------
    from canonical_rules import build_rules, load_docs
    rules = {r.id: r for r in build_rules()}

    # precompute correct verdicts for a pool of records (re-execution ground truth)
    pool = random.sample(RECORDS, 400)
    truth = []
    for r in pool:
        try:
            v = rules[r["rule"]].check(load_docs(r["file"]), r["file"])
        except Exception:
            v = "INSUFFICIENT_EVIDENCE"
        if v == r["verdict"]:
            truth.append(r)
    M = 20   # injected wrong verdicts
    ks = [0.01, 0.05, 0.10, 0.25, 0.50, 1.00]
    N = len(truth)
    strat = {"VIOLATING": [], "COMPLIANT": [], "INSUFFICIENT_EVIDENCE": []}
    for r in truth:
        strat[r["verdict"]].append(r)
    nH = {h: len(strat[h]) for h in strat}
    mH = {h: int(round(M * nH[h] / N)) for h in strat}
    det_exp = {}
    for k in ks:
        kh = {h: min(nH[h], int(round(k * N * nH[h] / N))) for h in strat}
        p = 1.0
        for h in strat:
            nh, mh = nH[h], mH[h]
            x = min(kh[h], nh)
            p *= math.comb(nh - mh, x) / math.comb(nh, x) if nh >= x else 0.0
        det_exp[repr(k)] = round(1 - p, 4)
    det_emp = {}
    TRIALS = 200
    for k in ks:
        hit = 0
        for _ in range(TRIALS):
            wrong = set()
            for h in strat:
                mh = mH[h]
                if mh:
                    wrong |= set(random.sample(range(nH[h]), mh))
            # build verdict map with wrong values injected
            wrongset = set()
            for h in strat:
                idxs = random.sample(strat[h], mH[h])
                for r in idxs:
                    wrongset.add((r["file"], r["rule"]))
            sample = []
            kh = int(k * N)
            per_h = {h: int(round(kh * nH[h] / N)) for h in strat}
            for h in strat:
                sample += random.sample(strat[h], min(per_h[h], nH[h]))
            caught = any((r["file"], r["rule"]) in wrongset for r in sample)
            if caught:
                hit += 1
        det_emp[repr(k)] = round(hit / TRIALS, 4)
    res["v3_sampling"] = {"N": N, "m": M, "expected_detection": det_exp,
                          "empirical_detection": det_emp}
    print("== V3 detection probability (N=%d, m=%d)" % (N, M))
    for k in ks:
        print("  k=%5.0f%%  expected=%.3f  empirical=%.3f" % (
            100 * k, det_exp[repr(k)], det_emp[repr(k)]))

    json.dump(res, open(os.path.join(OUT, "e20_anomaly_injection.json"), "w",
                        encoding="utf-8"), indent=1)
    print("[e20] saved e20_anomaly_injection.json")


if __name__ == "__main__":
    main()
