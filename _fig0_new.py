def fig0_system():
    """System architecture: left-to-right four-stage deterministic pipeline."""
    fig, ax = plt.subplots(figsize=(150 / 25.4, 78 / 25.4))
    ax.set_xlim(0, 150)
    ax.set_ylim(0, 78)
    ax.axis("off")

    def box(x, y, w, h, text, fc, ec=None, fs=6.5, weight="normal", tc="black"):
        ax.add_patch(plt.Rectangle((x, y), w, h, facecolor=fc,
                                   edgecolor=ec or fc, linewidth=0.8))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
                fontsize=fs, fontweight=weight, color=tc, linespacing=1.4)

    def arrow(x1, y1, x2, y2, color="#444444", style="-|>"):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle=style, color=color, lw=1.0))

    # stage labels on top
    for x, lab in [(19, "input"), (53, "C1"), (85, "C2"), (117, "C3"), (142, "C4")]:
        ax.text(x, 74, lab, ha="center", fontsize=6.5, color="#666666",
                fontweight="bold")

    # input
    box(4, 42, 30, 26, "Kubernetes manifests\n(4,109 files)\n+ scanner check\ncatalogues (5, 330 entries)",
        "white", ec=OI["grey"], fs=6.0)

    # C1
    box(40, 46, 26, 22, "C1  Rule compiler\n\n113 canonical rules\nexplicit predicates\nno learning",
        OI["sky"], fs=6.0, tc="white")
    # C2
    box(72, 46, 26, 22, "C2  Semantic\ngrounding\n\nworkload / control-plane\n/ RBAC / objects",
        OI["blue"], fs=6.0, tc="white")
    # C3
    box(104, 40, 26, 28, "C3  Adjudicator\n(conjunctive)\n\nVIOLATING /\nCOMPLIANT /\nINSUFFICIENT\nEVIDENCE",
        OI["vermillion"], fs=5.8, tc="white")
    # C4
    box(136, 40, 12, 28, "C4\n\nCertificate\n+ registry\ndigest",
        OI["green"], fs=5.8, tc="white")

    # outputs row
    box(104, 10, 26, 18, "three-valued\nverdicts per file\n(1,298 decisions)",
        "white", ec=OI["vermillion"], fs=6.0)
    box(136, 10, 12, 18, "Verify1\nO(|Rf|)\nhash check",
        "white", ec=OI["green"], fs=5.8)

    # envelope annotation under C1
    box(40, 10, 26, 18, "compiled envelope\n104/230 dirs (45.2%)\n126 dirs disclosed\nas not audited",
        "white", ec=OI["sky"], fs=5.8)

    arrow(34, 55, 40, 57)                 # input -> C1
    arrow(66, 57, 72, 57)                 # C1 -> C2
    arrow(98, 57, 104, 57)                # C2 -> C3
    arrow(130, 57, 136, 57)               # C3 -> C4
    arrow(117, 40, 117, 28)               # C3 -> verdicts
    arrow(142, 40, 142, 28)               # C4 -> Verify1
    ax.text(75, 2, "Every component is a pure function of the input; the certificate states scope exactly.",
            ha="center", fontsize=6.5, style="italic", color="#444444")
    save(fig, "fig0_system", panels=False)


