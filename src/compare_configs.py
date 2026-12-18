"""Part 4.2: compare the baseline and lean configurations on the same cases, with the repeats.

Reads reports/part4/scores/<label>.json (from score_eval.py) and reports/part4/runs/<label>.jsonl.
Writes reports/part4/scores/comparison.json and reports/part4/figures/efficiency_paired.png.

Usage: python src/compare_configs.py
"""
import json
import statistics

import matplotlib
import numpy as np
from scipy import stats

from config import ROOT

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PART4 = ROOT / "reports" / "part4"
RUNS = {"baseline": ["baseline_run1", "baseline_run2"], "lean": ["lean_run1", "lean_run2"]}
MEASURES = ["seconds", "energy_j", "energy_above_idle_j", "energy_above_common_idle_j", "package_j", "dram_j", "prompt_tokens",
            "cached_prompt_tokens", "completion_tokens", "llm_calls", "tool_calls", "cpu_s", "peak_rss_mb"]
BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e6e6e6"


def load(label):
    return json.loads((PART4 / "scores" / f"{label}.json").read_text(encoding="utf-8"))


def batch_events(label):
    lines = [json.loads(l) for l in (PART4 / "runs" / f"{label}.jsonl").read_text(encoding="utf-8").splitlines()]
    return ([l["idle"] for l in lines if l["event"] == "batch_started"],
            [l for l in lines if l["event"] == "setup"],
            [l for l in lines if l["event"] == "investigation"])


def summary(values):
    return {"mean": round(statistics.mean(values), 1), "sd": round(statistics.stdev(values), 1), "n": len(values)}


def setup_per_investigation(config):
    """Baseline loads the model for every investigation; lean once per batch segment, shared by its cases."""
    joules, seconds = [], []
    for label in RUNS[config]:
        _, setups, investigations = batch_events(label)
        if config == "baseline":
            joules += [i["setup"]["energy_j"]["total"] for i in investigations]
            seconds += [i["setup"]["seconds"] for i in investigations]
        else:
            joules.append(sum(s["energy_j"]["total"] for s in setups) / len(investigations))
            seconds.append(sum(s["seconds"] for s in setups) / len(investigations))
    return {"energy_j": summary(joules) if len(joules) > 1 else joules, "seconds": summary(seconds)
            if len(seconds) > 1 else seconds}


def figure(case_ids, base, lean, path):
    order = np.argsort(base["energy_j"])
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 6.4), dpi=200, sharey=True)
    plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans"]
    for ax, key, scale, title in ((axes[0], "energy_j", 1e-3, "Energy per investigation (kJ, package + DRAM)"),
                                  (axes[1], "seconds", 1, "Time per investigation (s)")):
        y = np.arange(len(case_ids))
        b, l = np.asarray(base[key])[order] * scale, np.asarray(lean[key])[order] * scale
        for yi, bi, li in zip(y, b, l):
            ax.plot([bi, li], [yi, yi], color=GRID, linewidth=2, zorder=1)
        ax.scatter(b, y, s=40, color=BLUE, edgecolor="white", linewidth=1.5, zorder=2, label="Baseline")
        ax.scatter(l, y, s=40, color=ORANGE, edgecolor="white", linewidth=1.5, zorder=3, label="Lean")
        for value, colour_name, x in ((np.mean(b), "Baseline", np.mean(b)), (np.mean(l), "Lean", np.mean(l))):
            ax.axvline(x, color=MUTED, linewidth=1, linestyle=(0, (2, 2)), zorder=0)
            ax.text(x, len(case_ids) - 0.2, f"{colour_name} mean\n{value:,.1f}" if scale != 1 else
                    f"{colour_name} mean\n{value:,.0f}", ha="center", va="bottom", fontsize=7.5, color=MUTED,
                    bbox={"facecolor": "white", "edgecolor": "none", "pad": 1.5}, zorder=4)
        ax.set_title(title, loc="left", fontsize=10, color=INK, pad=26)
        ax.tick_params(length=0, labelsize=8, colors=INK)
        ax.grid(axis="x", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        for spine in ax.spines.values():
            spine.set_visible(False)
    axes[0].set_yticks(np.arange(len(case_ids)), [case_ids[i] for i in order])
    axes[0].legend(loc="lower right", frameon=False, fontsize=8)
    fig.text(0.01, 0.005, "Each row is one held-out case; each dot is the mean of two runs. Same model, cases and "
             "hardware (Intel i5-10210U, CPU only). Energy measured with the processor's RAPL counters.",
             fontsize=7, color=MUTED)
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def main():
    scores = {label: load(label) for runs in RUNS.values() for label in runs}
    cases = {label: {c["case_id"]: c for c in s["cases"]} for label, s in scores.items()}
    case_ids = list(cases["baseline_run1"])
    # The 60 s idle readings before each batch segment vary with background load (1.9 to 13.3 W), so subtracting
    # each segment's own reading adds that noise to the comparison. One common idle power (the median of all
    # readings) is subtracted from every investigation instead; energy_above_idle_j keeps the per-segment version.
    readings = [i["package_w"] + i["dram_w"] for runs in RUNS.values() for label in runs for i in batch_events(label)[0]]
    common_idle_w = statistics.median(readings)
    for label in cases:
        for c in cases[label].values():
            c["energy_above_common_idle_j"] = c["energy_j"] - common_idle_w * c["seconds"]
    out = {"common_idle_w": round(common_idle_w, 2), "idle_readings_w": [round(r, 2) for r in readings],
           "configurations": {}, "repeats": {}, "paired": {}, "decisions": {}}
    for config, labels in RUNS.items():
        pooled = [c for label in labels for c in cases[label].values()]
        out["configurations"][config] = {m: summary([c[m] for c in pooled]) for m in MEASURES} | {
            "setup_per_investigation": setup_per_investigation(config)}
        for label in labels:
            idle, _, _ = batch_events(label)
            out["repeats"][label] = {"seconds_mean": round(statistics.mean(c["seconds"] for c in cases[label].values()), 1),
                                     "energy_j_mean": round(statistics.mean(c["energy_j"] for c in cases[label].values()), 1),
                                     "idle_readings_w": [round(i["package_w"] + i["dram_w"], 2) for i in idle],
                                     "quality": scores[label]["quality_trained_classes"]["agent"],
                                     "probe": scores[label]["unseen_class_probe"],
                                     "execution_evidence": scores[label]["execution_evidence"]}
    per_case = {config: {m: [statistics.mean(cases[label][c][m] for label in labels) for c in case_ids]
                         for m in MEASURES} for config, labels in RUNS.items()}
    for m in MEASURES:
        b, l = np.array(per_case["baseline"][m]), np.array(per_case["lean"][m])
        d = l - b
        low, high = stats.t.interval(0.95, len(d) - 1, loc=d.mean(), scale=stats.sem(d)) if d.std() else (d.mean(), d.mean())
        out["paired"][m] = {"baseline_mean": round(b.mean(), 1), "lean_mean": round(l.mean(), 1),
                            "difference_mean": round(d.mean(), 1), "difference_ci95": [round(low, 1), round(high, 1)],
                            "change_percent": round(100 * d.mean() / b.mean(), 1),
                            "cases_lower_with_lean": int((d < 0).sum()), "cases": len(d),
                            "wilcoxon_p": float(f"{stats.wilcoxon(d).pvalue:.2g}") if d.any() else None}
    labels_of = {label: {c: cases[label][c]["agent_label"] for c in case_ids} for label in cases}
    out["decisions"] = {
        "baseline_run1_vs_run2_same": sum(labels_of["baseline_run1"][c] == labels_of["baseline_run2"][c] for c in case_ids),
        "lean_run1_vs_run2_same": sum(labels_of["lean_run1"][c] == labels_of["lean_run2"][c] for c in case_ids),
        "baseline_vs_lean_changed": [
            {"case_id": c, "group": cases["baseline_run1"][c]["group"], "category": cases["baseline_run1"][c]["category"],
             "detector": cases["baseline_run1"][c]["predicted_class"],
             "baseline": sorted({labels_of[l][c] for l in RUNS["baseline"]}),
             "lean": sorted({labels_of[l][c] for l in RUNS["lean"]})}
            for c in case_ids if {labels_of[l][c] for l in RUNS["baseline"]} != {labels_of[l][c] for l in RUNS["lean"]}],
        "cases": len(case_ids)}
    (PART4 / "scores" / "comparison.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    (PART4 / "figures").mkdir(exist_ok=True)
    figure(case_ids, per_case["baseline"], per_case["lean"], PART4 / "figures" / "efficiency_paired.png")
    print(json.dumps({"common_idle_w": out["common_idle_w"], "idle_readings_w": out["idle_readings_w"],
                      "paired": out["paired"], "setup": {k: v["setup_per_investigation"]
                                                         for k, v in out["configurations"].items()}}, indent=1))


if __name__ == "__main__":
    main()
