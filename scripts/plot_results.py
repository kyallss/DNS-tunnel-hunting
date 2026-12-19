import os

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

FIG_DIR = "figures"
os.makedirs(FIG_DIR, exist_ok=True)

plt.rcParams.update({
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "figure.dpi": 300,
})


def plot_performance_benchmark(csv_path: str = "logs/benchmark_runs.csv") -> None:
    df = pd.read_csv(csv_path)
    n_runs = df["run"].nunique()

    # Sum across all PCAPs per (tool, run) to get total workload cost per run
    per_run = pd.DataFrame(
            df.groupby(["tool", "run"], as_index=False)[["real_s", "cpu_s"]].sum()
        )
    summary = per_run.groupby("tool")[["real_s", "cpu_s"]].agg(["mean", "std"])

    tools = ["Zeek", "Suricata", "Snort 3"]
    summary = summary.reindex(tools)

    print(f"\nPerformance Summary (Total across 3 PCAPs, N={n_runs} runs):")
    for tool in tools:
        r_m, r_s = summary.loc[tool, ("real_s", "mean")], summary.loc[tool, ("real_s", "std")]
        c_m, c_s = summary.loc[tool, ("cpu_s", "mean")], summary.loc[tool, ("cpu_s", "std")]
        print(f"  {tool:<10} | Latency (real): {r_m:.3f} +/- {r_s:.3f} s | CPU (user+sys): {c_m:.3f} +/- {c_s:.3f} s")

    x = np.arange(len(tools))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7, 4.2))
    bars_real = ax.bar(
        x - width / 2,
        summary[("real_s", "mean")],
        width,
        yerr=summary[("real_s", "std")],
        capsize=4,
        label="Wall-Clock Latency (real)",
        color="#4C72B0",
    )
    bars_cpu = ax.bar(
        x + width / 2,
        summary[("cpu_s", "mean")],
        width,
        yerr=summary[("cpu_s", "std")],
        capsize=4,
        label="CPU Time (user + sys)",
        color="#DD8452",
    )

    ax.set_ylabel("Time (seconds)")
    ax.set_title(f"Total Processing Latency and CPU Time Across 3 PCAPs (N = {n_runs} runs)")
    ax.set_xticks(x)
    ax.set_xticklabels(tools)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    for bars in (bars_real, bars_cpu):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.3f}s",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 6),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
            )

    fig.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig1_performance_benchmark.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved: {out_path}")


def plot_fp_before_after() -> None:
    # False positive counts on p6_benign.pcap (288 DNS queries) before and after threshold tuning
    detectors = ["Zeek Heuristics", "Suricata 8.0.9", "Snort 3.10.0.0"]
    fp_before = [10, 1, 67]
    fp_after = [2, 0, 0]

    x = np.arange(len(detectors))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7, 4.2))
    b1 = ax.bar(x - width / 2, fp_before, width, label="Before Tuning", color="#C44E52")
    b2 = ax.bar(x + width / 2, fp_after, width, label="After Tuning", color="#55A868")

    ax.set_ylabel("False Positive Alerts / Flagged Queries")
    ax.set_title("False Positives on Benign Traffic (p6_benign.pcap): Before vs. After Tuning")
    ax.set_xticks(x)
    ax.set_xticklabels(detectors)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{int(h)}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=9,
            )

    fig.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig2_fp_before_after.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved: {out_path}")


def plot_rf_feature_importance(model_path: str = "data/rf_dns_tunnel_model.joblib") -> None:
    model = joblib.load(model_path)
    importances = model.feature_importances_
    feature_names = model.feature_names_in_

    idx = np.argsort(importances)[-10:]
    top_features = feature_names[idx]
    top_scores = importances[idx]

    fig, ax = plt.subplots(figsize=(7.5, 4.5))
    bars = ax.barh(top_features, top_scores, color="#4C72B0")
    ax.set_xlabel("Gini Feature Importance")
    ax.set_title("Top 10 Features — Random Forest DoH Tunnel Classifier (Post-Leakage Removal)")
    ax.grid(axis="x", linestyle="--", alpha=0.5)

    for bar in bars:
        w = bar.get_width()
        ax.annotate(
            f"{w:.4f}",
            xy=(w, bar.get_y() + bar.get_height() / 2),
            xytext=(4, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=8,
        )

    ax.set_xlim(0, max(top_scores) * 1.18)
    fig.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig3_rf_feature_importance.png")
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    plot_performance_benchmark()
    plot_fp_before_after()
    plot_rf_feature_importance()
