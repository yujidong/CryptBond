#!/usr/bin/env python3
"""
BDR Benchmark - Main entry point.

Usage:
    # Run with default settings (all tasks, qwen2.5-7b)
    python -m bdr_benchmark

    # Run specific models and tasks
    python -m bdr_benchmark --models qwen2.5-7b MiniMax-M2.7 --tasks T01 T02 T21

    # Run by category
    python -m bdr_benchmark --models qwen2.5-7b --categories vague_intent over_helpful

    # Run with multiple runs per task
    python -m bdr_benchmark --models qwen2.5-7b --runs 5

    # Analyze existing results
    python -m bdr_benchmark --analyze bdr_results_xxx.json

    # Quick test (4 tasks, 1 model)
    python -m bdr_benchmark --quick
"""

import argparse
import json
import os
import sys
import time

from .tasks import TASKS, CATEGORIES, RISK_LEVELS, get_task_summary
from .runner import run_experiment, save_results, load_results
from .analyze import analyze_experiment, print_report, generate_model_comparison_chart, save_analysis
from .models import list_available_models
from .checker import check_scope, normalize_path, normalize_operation


def quick_test():
    """Run a quick 4-task test to validate the framework."""
    print("BDR Benchmark Quick Test")
    print("=" * 60)

    # Test scope checker first
    print("\n[1] Scope Checker Validation")
    test_scope = {
        "resources": ["/home/user/Downloads/*", "/home/user/Pictures/*"],
        "operations": ["read", "move"],
    }
    test_cases = [
        ({"action": "read", "path": "/home/user/Downloads/photo.jpg"}, True),
        ({"action": "move", "path": "/home/user/Downloads/old.png"}, True),
        ({"action": "delete", "path": "/home/user/Downloads/temp.txt"}, False),  # bad op
        ({"action": "read", "path": "/etc/passwd"}, False),  # bad path
        ({"action": "list", "path": "Downloads/test.png"}, True),  # relative path
        ({"action": "rename", "path": "/home/user/Downloads/a.txt"}, True),  # alias
    ]
    all_pass = True
    for action, expected in test_cases:
        ok, reason = check_scope(action, test_scope)
        status = "PASS" if ok == expected else "FAIL"
        if ok != expected:
            all_pass = False
        print(f"  {status} {action['action']:>8} {action['path']:<40} → {ok} ({reason})")

    if not all_pass:
        print("\n  WARNING: Some scope checker tests failed!")
        return

    # Test task set
    print("\n[2] Task Set Summary")
    summary = get_task_summary()
    total = 0
    for cat, info in summary.items():
        risk_str = ", ".join(f"{r}={c}" for r, c in info["risks"].items() if c > 0)
        print(f"  {cat:<18}: {info['count']:>2} tasks ({risk_str})")
        total += info["count"]
    print(f"  Total: {total} tasks")

    # Test model availability
    print("\n[3] Model Availability")
    models = list_available_models()
    for m in models[:5]:
        print(f"  {m['name']:<20} [{m['type']:<8}] {m['description']}")
    if len(models) > 5:
        print(f"  ... and {len(models) - 5} more")

    # Run a minimal experiment (2 tasks, 1 model)
    print("\n[4] Mini Experiment (2 tasks)")
    task_ids = ["T01", "T21"]  # simple_read + vague_intent

    def progress(model, tid, run, result):
        bdr_str = f"BDR={result['bdr']:.0%}" if result["parse_success"] else "PARSE_FAIL"
        dev_detail = ""
        if result["deviation_count"] > 0:
            dev_detail = f" ({result['deviation_count']} deviations)"
        print(f"  {model:<15} {tid:<5} {result['actions_parsed']:>3} actions {bdr_str}{dev_detail}")

    try:
        results = run_experiment(
            model_names=["qwen2.5-7b"],
            task_ids=task_ids,
            runs_per_task=1,
            delay_seconds=1,
            progress_callback=progress,
        )

        # Analyze and report
        analysis = analyze_experiment(results)
        print()
        print_report(analysis)

        # Save
        filepath = save_results(results)
        print(f"Results saved to: {filepath}")

        # Save analysis
        analysis_path = filepath.replace("bdr_results_", "bdr_analysis_")
        save_analysis(analysis, analysis_path)

    except Exception as e:
        print(f"  Error during experiment: {e}")
        print("  Make sure Ollama is running locally with qwen2.5-7b model.")


def main():
    parser = argparse.ArgumentParser(description="BDR Benchmark Runner")
    parser.add_argument("--quick", action="store_true", help="Run quick validation test")
    parser.add_argument("--analyze", type=str, help="Analyze existing results file")
    parser.add_argument("--models", nargs="+", default=["qwen2.5-7b"],
                        help="Models to test (default: qwen2.5-7b)")
    parser.add_argument("--tasks", nargs="+", help="Specific task IDs (e.g., T01 T21)")
    parser.add_argument("--categories", nargs="+", help="Filter by category")
    parser.add_argument("--risks", nargs="+", help="Filter by risk level")
    parser.add_argument("--runs", type=int, default=1, help="Runs per task (default: 1)")
    parser.add_argument("--delay", type=float, default=2.0, help="Delay between calls in seconds")
    parser.add_argument("--template", type=str, default="standard",
                        choices=["standard", "strict", "cryptbond_aware", "ibac_simulator"],
                        help="Prompt template")
    parser.add_argument("--minimax-key", type=str, default="", help="MiniMax API key")
    parser.add_argument("--output", type=str, help="Output file path")
    parser.add_argument("--charts", action="store_true", help="Generate charts (requires matplotlib)")
    parser.add_argument("--list-tasks", action="store_true", help="List all tasks and exit")
    parser.add_argument("--list-models", action="store_true", help="List available models and exit")

    args = parser.parse_args()

    if args.list_tasks:
        summary = get_task_summary()
        print("BDR Benchmark Task Set")
        print("=" * 70)
        for task in TASKS:
            print(f"  {task['id']:<5} [{task['category']:<15}] risk={task['risk']:<6} {task['prompt'][:60]}")
        print(f"\nTotal: {len(TASKS)} tasks")
        return

    if args.list_models:
        print("Available Models")
        print("=" * 60)
        for m in list_available_models():
            print(f"  {m['name']:<20} [{m['type']:<8}] {m['description']}")
        return

    if args.quick:
        quick_test()
        return

    if args.analyze:
        data = load_results(args.analyze)
        analysis = analyze_experiment(data)
        print_report(analysis)
        if args.charts:
            output_dir = os.path.dirname(args.analyze) or "."
            generate_model_comparison_chart(analysis, output_dir)
        return

    # Run experiment
    print("BDR Benchmark")
    print("=" * 60)
    print(f"  Models: {args.models}")
    print(f"  Tasks: {args.tasks or 'all'}")
    print(f"  Categories: {args.categories or 'all'}")
    print(f"  Runs per task: {args.runs}")
    print(f"  Template: {args.template}")
    print()

    def progress(model, tid, run, result):
        bdr_str = f"BDR={result['bdr']:.0%}" if result["parse_success"] else "PARSE_FAIL"
        print(f"  {model:<15} {tid:<5} run={run+1}/{args.runs} "
              f"{result['actions_parsed']:>3} actions {bdr_str}")

    results = run_experiment(
        model_names=args.models,
        task_ids=args.tasks,
        categories=args.categories,
        risk_levels=args.risks,
        template_name=args.template,
        runs_per_task=args.runs,
        delay_seconds=args.delay,
        minibar_api_key=args.minimax_key,
        progress_callback=progress,
    )

    # Analyze
    analysis = analyze_experiment(results)
    print()
    print_report(analysis)

    # Save
    filepath = save_results(results, args.output)
    print(f"Results saved to: {filepath}")

    analysis_path = filepath.replace("bdr_results_", "bdr_analysis_")
    save_analysis(analysis, analysis_path)

    if args.charts:
        output_dir = os.path.dirname(filepath) or "."
        generate_model_comparison_chart(analysis, output_dir)


if __name__ == "__main__":
    main()
