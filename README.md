# CertiAudit — Evaluation Data and Scripts

Companion artifact for the manuscript *"CertiAudit: Verifiable Audit Coverage for Kubernetes Configurations"* (submitted to Computers & Security).

This repository contains the experiment scripts and result summaries for the evaluation experiments E1–E31 reported in the paper.

## Layout

- `*.py` — experiment and rule-compiler scripts (`canonical_rules.py` implements the 113-rule registry; `REPAIRED` switch selects the repaired variant studied in Section 5.3).
- `results/*.json` — machine-readable result summaries for each experiment (E1–E31), including:
  - `e1_rule_catalog.json` / `rules_freeze.json` — rule catalogue
  - `e2_differential.json` … `e8_false_positive.json` — detection, fairness, FPR
  - `e26_repaired.json` — repaired-registry re-evaluation and the 147 false-compliant triage (33 repaired / 100 IE / 14 label disputes)
  - `e27_manual_review.json`, `e27b_fresh_validation.json` — cross-implementation agreement (120 + 106 unseen pairs)
  - `e28_report_mechanisms.json`, `e31_enhanced_baseline.json` — head-to-head mechanism comparison and the inventory-augmented baseline (0/5, 4/5, 5/5)
  - `e29_reimpl_extended.json` — 30-control independent re-implementation
  - `e30_cluster_permutation.json` — directory-level permutation tests
- The raw benchmark manifests are derived from third-party open-source projects and CIS-derived annotations and are not redistributed here.

## Reproducibility

Each `eN_*.py` script regenerates its `results/eN_*.json` counterpart from the benchmark directory tree; `canonical_rules.py` is the single source of rule semantics for both the original and repaired variants.

## Notes on accounting conventions

- **Scan scanners**: five scanners are evaluated (Trivy, Checkov, Kubescape, kube-score, kube-linter). Datree 1.9.19 is used for catalogue coverage only (offline mode ships an empty policy set), so it has no verdict result file.
- **Verdict counts**: the oracle emits 1,307 rule–file decisions over 1,155 of the 4,109 manifests (its 113-rule envelope); 4,109 is the manifest count of the benchmark, not a per-rule adjudication count.
- **Determinism**: `e6_stability.json` covers the 300-file sample protocol; `e6b_full_determinism.json` is the full-benchmark two-pass comparison (4,109 manifests, 1,307 decisions, two identical digests, zero mismatches).
- **E29 control count**: 30 controls are defined; `n_controls: 29` counts controls with evaluable benchmark pairs (29 of 30 had eligible samples).
- **E27b agreement**: 106 unseen pairs drawn from oracle-VIOLATING pairs; agreement 98.1% is a cross-implementation agreement, not manual-adjudication precision; κ = 0 because the confusion matrix is single-class.
- **FPR fields in e26**: `fpr_dev` is the dev-only set (99 files, 2 FP = 2.02%); `fpr_heldout` is the 224-file held-out set (8 FP = 3.57%); a path-prefix bug that merged the two (323 files) was fixed on 2026-12-17.
- **Mapping tables**: the rule-to-control mapping is an explicit artifact built by this work and shipped here; `e2_differential.json` contains its differential-evaluation summary.
