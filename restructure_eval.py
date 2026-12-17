# -*- coding: utf-8 -*-
"""Restructure Section 5 (Evaluation): 16 flat subsections -> 6 grouped
subsections with subsubsections, per round-7 review (P1).

Group order:
  5.1 Detection effectiveness (RQ1-RQ2):  repro-results, fairness
  5.2 Semantic reliability (RQ3,RQ5):     fpr, error-analysis, repair, annotation
  5.3 Certificate verifiability (RQ4):    report-comparison, enhanced-baseline,
                                          certverify-results, certificates, stability
  5.4 External validity (RQ2,RQ6):        external, blind, manual-review
  5.5 Ablation and version drift (RQ5):   ablation, drift
  5.6 Performance and scalability (RQ6):  performance
"""
import re, io, sys

PATH = r"C:\Users\Administrator\WorkBuddy\论文\安全\aris-night\paper\main.tex"
text = io.open(PATH, encoding="utf-8").read()
lines = text.split("\n")

sec_eval = next(i for i, l in enumerate(lines) if l.startswith(r"\section{Evaluation}"))
sec_disc = next(i for i, l in enumerate(lines)
                if l.startswith(r"\section{Discussion}"))
region = lines[sec_eval + 1:sec_disc]  # inside Evaluation

# ---- split region into blocks by \subsection lines -----------------------
starts = [i for i, l in enumerate(region) if l.startswith(r"\subsection{")]
intro = region[:starts[0]]
blocks = {}
order = []
for j, s in enumerate(starts):
    e = starts[j + 1] if j + 1 < len(starts) else len(region)
    blk = region[s:e]
    m = re.search(r"\\label\{(sec:[^}]+)\}", "\n".join(blk))
    key = m.group(1) if m else "nolabel%d" % j
    blocks[key] = blk
    order.append(key)
print("found blocks:", order)

# ---- demote all group-member blocks to \subsubsection --------------------
def demote(blk):
    out = []
    for l in blk:
        if l.startswith(r"\subsection{"):
            l = r"\subsubsection{" + l[len(r"\subsection{"):]
        out.append(l)
    return out

GROUPS = [
    (r"\subsection{Detection effectiveness (RQ1--RQ2)}",
     ["sec:repro-results", "sec:fairness"]),
    (r"\subsection{Semantic reliability (RQ3, RQ5)}",
     ["sec:fpr", "sec:error-analysis", "sec:repair", "sec:annotation"]),
    (r"\subsection{Certificate verifiability (RQ4)}",
     ["sec:report-comparison", "sec:enhanced-baseline",
      "sec:certverify-results", "sec:certificates", "sec:stability"]),
    (r"\subsection{External validity (RQ2, RQ6)}",
     ["sec:external", "sec:blind", "sec:manual-review"]),
    (r"\subsection{Ablation and version drift (RQ5)}",
     ["sec:ablation", "sec:drift"]),
    (r"\subsection{Performance and scalability (RQ6)}",
     ["sec:performance"]),
]

missing = [k for _, g in GROUPS for k in g if k not in blocks]
if missing:
    sys.exit("MISSING BLOCKS: %s" % missing)

new_region = list(intro)
for title, keys in GROUPS:
    new_region.append(title)
    new_region.append("")
    for k in keys:
        new_region.extend(demote(blocks[k]))

out = lines[:sec_eval + 1] + new_region + lines[sec_disc:]
io.open(PATH, "w", encoding="utf-8", newline="\n").write("\n".join(out))
print("done; region %d lines -> %d lines" % (len(region), len(new_region)))
