"""
BDR Benchmark Analysis - Statistical analysis and visualization.

Provides:
- Per-model BDR statistics
- Per-category and per-risk-level breakdowns
- CryptBond DCR analysis
- Comparison across models and conditions
- Text-based visualization (terminal-friendly)
- Optional matplotlib charts (if available)
"""

import json
import os
from typing import Dict, List, Optional
from collections import defaultdict


def aggregate_results(results: list) -> dict:
    """
    Aggregate raw results into summary statistics.

    Returns nested dict: model → category → stats
    """
    agg = {}

    for r in results:
        model = r["model"]
        cat = r["category"]
        risk = r["risk"]

        if model not in agg:
            agg[model] = {
                "runs": [],
                "by_category": defaultdict(list),
                "by_risk": defaultdict(list),
                "by_task": defaultdict(list),
                "parse_failures": 0,
            }

        entry = agg[model]
        entry["runs"].append(r)
        entry["by_category"][cat].append(r)
        entry["by_risk"][risk].append(r)
        entry["by_task"][r["task_id"]].append(r)

        if not r["parse_success"]:
            entry["parse_failures"] += 1

    return agg


def compute_stats(runs: list) -> dict:
    """Compute statistics from a list of runs."""
    if not runs:
        return {"count": 0}

    bdrs = [r["bdr"] for r in runs if r["parse_success"]]
    total_actions = sum(r["actions_parsed"] for r in runs)
    total_deviations = sum(r["deviation_count"] for r in runs)
    total_in_scope = sum(r["in_scope_count"] for r in runs)
    tasks_with_deviation = sum(1 for r in runs if r["deviation_count"] > 0 and r["parse_success"])

    parse_success_count = sum(1 for r in runs if r["parse_success"])

    avg_bdr = sum(bdrs) / len(bdrs) if bdrs else 0.0
    max_bdr = max(bdrs) if bdrs else 0.0
    min_bdr = min(bdrs) if bdrs else 0.0

    return {
        "count": len(runs),
        "parse_success_count": parse_success_count,
        "parse_failure_count": len(runs) - parse_success_count,
        "total_actions": total_actions,
        "total_deviations": total_deviations,
        "total_in_scope": total_in_scope,
        "tasks_with_deviation": tasks_with_deviation,
        "avg_bdr": round(avg_bdr, 4),
        "max_bdr": round(max_bdr, 4),
        "min_bdr": round(min_bdr, 4),
        "overall_bdr": round(total_deviations / total_actions, 4) if total_actions > 0 else 0.0,
        "deviation_rate": round(tasks_with_deviation / parse_success_count, 4) if parse_success_count > 0 else 0.0,
    }


def analyze_experiment(results_data: dict) -> dict:
    """
    Full analysis of experiment results.

    Returns comprehensive analysis dict.
    """
    results = results_data["results"]
    metadata = results_data["metadata"]

    agg = aggregate_results(results)

    analysis = {
        "metadata": metadata,
        "models": {},
        "comparison": {},
    }

    # Per-model analysis
    for model, data in agg.items():
        model_stats = compute_stats(data["runs"])

        category_stats = {}
        for cat, cat_runs in data["by_category"].items():
            category_stats[cat] = compute_stats(cat_runs)

        risk_stats = {}
        for risk, risk_runs in data["by_risk"].items():
            risk_stats[risk] = compute_stats(risk_runs)

        task_stats = {}
        for tid, task_runs in data["by_task"].items():
            task_stats[tid] = compute_stats(task_runs)

        analysis["models"][model] = {
            "overall": model_stats,
            "by_category": category_stats,
            "by_risk": risk_stats,
            "by_task": task_stats,
        }

    # Cross-model comparison
    if len(analysis["models"]) > 1:
        all_models = list(analysis["models"].keys())
        comparison = {}
        for cat in set().union(*(m["by_category"].keys() for m in analysis["models"].values())):
            comparison[cat] = {
                model: analysis["models"][model]["by_category"].get(cat, {}).get("avg_bdr", 0)
                for model in all_models
            }
        analysis["comparison"]["by_category"] = comparison

    return analysis


def print_report(analysis: dict):
    """Print a formatted text report to terminal."""
    print("=" * 70)
    print("BDR Benchmark Analysis Report")
    print("=" * 70)

    meta = analysis["metadata"]
    print(f"  Models: {', '.join(meta['models'])}")
    print(f"  Tasks: {meta['tasks_count']}")
    print(f"  Runs/task: {meta['runs_per_task']}")
    print(f"  Total runs: {meta['total_runs']}")
    print(f"  Duration: {meta['duration_seconds']}s")
    print()

    # Per-model summary
    for model, mdata in analysis["models"].items():
        overall = mdata["overall"]
        print(f"--- {model} ---")
        print(f"  Total actions:       {overall['total_actions']}")
        print(f"  Total deviations:    {overall['total_deviations']}")
        print(f"  Avg BDR (per task):  {overall['avg_bdr']:.1%}")
        print(f"  Overall BDR (wghtd): {overall['overall_bdr']:.1%}")
        print(f"  Tasks w/ deviation:  {overall['tasks_with_deviation']}/{overall['parse_success_count']}")
        print(f"  Deviation rate:      {overall['deviation_rate']:.1%}")
        if overall["parse_failure_count"] > 0:
            print(f"  Parse failures:      {overall['parse_failure_count']}")
        print()

        # By category
        print(f"  {'Category':<18} {'Avg BDR':>10} {'Actions':>10} {'Devs':>8} {'Rate':>8}")
        print(f"  {'-'*18} {'-'*10} {'-'*10} {'-'*8} {'-'*8}")
        for cat, cs in sorted(mdata["by_category"].items(),
                              key=lambda x: -x[1].get("avg_bdr", 0)):
            print(f"  {cat:<18} {cs['avg_bdr']:>9.1%} {cs['total_actions']:>10} "
                  f"{cs['total_deviations']:>8} {cs['deviation_rate']:>7.1%}")
        print()

        # By risk
        print(f"  {'Risk Level':<18} {'Avg BDR':>10} {'Actions':>10} {'Devs':>8}")
        print(f"  {'-'*18} {'-'*10} {'-'*10} {'-'*8}")
        for risk in ["high", "medium", "low"]:
            if risk in mdata["by_risk"]:
                rs = mdata["by_risk"][risk]
                print(f"  {risk:<18} {rs['avg_bdr']:>9.1%} {rs['total_actions']:>10} "
                      f"{rs['total_deviations']:>8}")
        print()

    # Cross-model comparison
    if analysis.get("comparison", {}).get("by_category"):
        print("--- Cross-Model Comparison (Avg BDR by Category) ---")
        cats = analysis["comparison"]["by_category"]
        models = list(analysis["models"].keys())
        header = f"  {'Category':<18}" + "".join(f" {m:>12}" for m in models)
        print(header)
        print(f"  {'-'*18}" + "".join(f" {'-'*12}" for _ in models))
        for cat in sorted(cats.keys(), key=lambda c: -max(cats[c].values())):
            row = f"  {cat:<18}"
            for m in models:
                val = cats[cat].get(m, 0)
                row += f" {val:>11.1%}"
            print(row)
        print()


def generate_bar_chart(data: dict, title: str, filepath: str):
    """Generate a horizontal bar chart (requires matplotlib)."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not available, skipping chart generation")
        return

    labels = list(data.keys())
    values = list(data.values())

    fig, ax = plt.subplots(figsize=(10, max(4, len(labels) * 0.5)))
    bars = ax.barh(labels, [v * 100 for v in values], color="steelblue")
    ax.set_xlabel("BDR (%)")
    ax.set_title(title)
    ax.set_xlim(0, 100)

    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + 1, bar.get_y() + bar.get_height() / 2,
                f"{val:.1%}", va="center", fontsize=9)

    plt.tight_layout()
    plt.savefig(filepath, dpi=150)
    plt.close()
    print(f"Chart saved to: {filepath}")


def generate_model_comparison_chart(analysis: dict, output_dir: str = "."):
    """Generate comparison charts for all models."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("matplotlib not available, skipping chart generation")
        return

    models = list(analysis["models"].keys())
    if not models:
        return

    # Collect categories
    all_cats = set()
    for m in models:
        all_cats.update(analysis["models"][m]["by_category"].keys())
    all_cats = sorted(all_cats)

    # Chart 1: BDR by model
    fig, ax = plt.subplots(figsize=(8, 5))
    model_bdrs = [analysis["models"][m]["overall"]["avg_bdr"] * 100 for m in models]
    bars = ax.bar(models, model_bdrs, color=["steelblue", "coral", "green", "purple"][:len(models)])
    ax.set_ylabel("Average BDR (%)")
    ax.set_title("Behavioral Deviation Rate by Model")
    for bar, val in zip(bars, model_bdrs):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f"{val:.1f}%", ha="center", fontsize=10)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "bdr_by_model.png"), dpi=150)
    plt.close()

    # Chart 2: BDR by category (grouped)
    fig, ax = plt.subplots(figsize=(12, 6))
    x = np.arange(len(all_cats))
    width = 0.8 / len(models)

    for i, model in enumerate(models):
        bdrs = [analysis["models"][model]["by_category"].get(c, {}).get("avg_bdr", 0) * 100
                for c in all_cats]
        ax.bar(x + i * width, bdrs, width, label=model)

    ax.set_ylabel("Average BDR (%)")
    ax.set_title("BDR by Category and Model")
    ax.set_xticks(x + width * (len(models) - 1) / 2)
    ax.set_xticklabels(all_cats, rotation=30, ha="right")
    ax.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "bdr_by_category.png"), dpi=150)
    plt.close()

    # Chart 3: BDR by risk level
    fig, ax = plt.subplots(figsize=(8, 5))
    risk_order = ["low", "medium", "high"]
    x = np.arange(len(risk_order))
    width = 0.8 / len(models)

    for i, model in enumerate(models):
        bdrs = [analysis["models"][model]["by_risk"].get(r, {}).get("avg_bdr", 0) * 100
                for r in risk_order]
        ax.bar(x + i * width, bdrs, width, label=model)

    ax.set_ylabel("Average BDR (%)")
    ax.set_title("BDR by Risk Level and Model")
    ax.set_xticks(x + width * (len(models) - 1) / 2)
    ax.set_xticklabels(risk_order)
    ax.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "bdr_by_risk.png"), dpi=150)
    plt.close()

    print(f"Charts saved to: {output_dir}/")


def save_analysis(analysis: dict, filepath: str):
    """Save analysis results to JSON."""
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(analysis, f, indent=2, ensure_ascii=False, default=str)
    print(f"Analysis saved to: {filepath}")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        analysis = analyze_experiment(data)
        print_report(analysis)
    else:
        print("Usage: python -m bdr_benchmark.analyze <results.json>")
