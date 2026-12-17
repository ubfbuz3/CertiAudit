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
