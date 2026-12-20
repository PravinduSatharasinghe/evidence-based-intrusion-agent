"""Draw Figure 2 of the final report from the recorded results and print report.html to REPORT.pdf with Microsoft Edge.

Usage: .venv\\Scripts\\python.exe reports\\part6\\build_report.py
"""
import json
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
BLUE, ORANGE, GREY, INK, MUTED, GRID = "#257de0", "#f47230", "#c9c9c9", "#191919", "#555555", "#e6e6e6"


def outcomes(batch):
    q = json.loads((ROOT / f"reports/part4/scores/{batch}.json").read_text(encoding="utf-8"))[
        "quality_trained_classes"]["agent"]
    right, decided = round(q["accuracy"] * 20), round(q["coverage"] * 20)
    return right, 20 - decided, decided - right


def energy_by_case(config):
    """Mean energy (kJ) of the two runs of each case."""
    found = defaultdict(list)
    for run in (1, 2):
        for line in (ROOT / f"reports/part4/runs/{config}_run{run}.jsonl").read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row["event"] == "investigation":
                found[row["case_id"]].append(row["measured"]["energy_j"]["total"] / 1000)
    assert len(found) == 24 and all(len(v) == 2 for v in found.values())
    return {case: sum(v) / 2 for case, v in found.items()}


def figure():
    plt.rcParams.update({"font.family": "Segoe UI", "font.size": 8, "text.color": INK, "axes.labelcolor": MUTED,
                         "xtick.color": MUTED, "ytick.color": INK, "svg.fonttype": "none"})
    fig, (left, right) = plt.subplots(1, 2, figsize=(6.9, 2.35), width_ratios=[1.55, 1], layout="constrained")

    rule = json.loads((HERE / "extra_checks.json").read_text())["rule_alone"]["baseline_run1"]
    rows = [("Detector alone", (15, 0, 5)), ("Agent, baseline", outcomes("baseline_run1")),
            ("Agent, lean", outcomes("lean_run1")),
            ("Detector + abstention rule,\nno LLM (post hoc)", (rule["right"], rule["undecided"], rule["wrong"]))]
    for y, (_, counts) in enumerate(rows):
        start = 0
        for count, colour, ink in zip(counts, (BLUE, GREY, ORANGE), ("white", INK, INK)):
            if count:
                left.barh(y, count, left=start, color=colour, height=0.62, edgecolor="white", linewidth=1.5)
                left.text(start + count / 2, y, str(count), ha="center", va="center", color=ink, fontsize=8.5)
            start += count
    left.set_yticks(range(len(rows)), [name for name, _ in rows])
    left.invert_yaxis()
    left.set_xlim(0, 20)
    left.set_xticks([])
    left.tick_params(length=0)
    left.spines[:].set_visible(False)
    left.set_title("(a) Decisions on the 20 trained-class cases", loc="left", fontsize=8.5, pad=16)
    for x, colour, name in ((0, BLUE, "right"), (4.2, GREY, "undecided"), (10, ORANGE, "wrong")):
        left.text(x, -0.62, "■", color=colour, fontsize=9, va="center")
        left.text(x + 0.9, -0.62, name, fontsize=8, va="center", color=MUTED)

    base, lean = energy_by_case("baseline"), energy_by_case("lean")
    right.plot([3.5, 7.5], [3.5, 7.5], color=MUTED, lw=1)
    right.plot([3.5, 7.5], [2.8, 6.0], color=MUTED, lw=1, ls=(0, (4, 3)))
    right.scatter(list(base.values()), [lean[c] for c in base], s=24, color=BLUE, edgecolor="white", linewidth=0.8, zorder=3)
    right.text(4.95, 5.2, "equal energy", color=MUTED, fontsize=7.5, rotation=45, rotation_mode="anchor",
               transform_rotates_text=True)
    right.text(6.8, 4.95, "20% less", color=MUTED, fontsize=7.5)
    right.set(xlim=(4.8, 7.3), ylim=(3.6, 7.0), xlabel="Baseline (kJ)", ylabel="Lean (kJ)")
    right.grid(color=GRID, lw=0.7)
    right.set_axisbelow(True)
    right.spines[:].set_visible(False)
    right.tick_params(length=0)
    right.set_title("(b) Energy per investigation, 24 cases", loc="left", fontsize=8.5)
    fig.savefig(HERE / "figure2.svg")
    plt.close(fig)


def pdf():
    out = HERE / "REPORT.pdf"
    out.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run([str(EDGE), "--headless=new", "--disable-gpu", f"--user-data-dir={profile}",
                        "--no-pdf-header-footer", "--generate-pdf-document-outline", f"--print-to-pdf={out}",
                        (HERE / "report.html").as_uri()], check=True, capture_output=True, timeout=120)
    print(out, out.stat().st_size, "bytes")


if __name__ == "__main__":
    figure()
    pdf()
