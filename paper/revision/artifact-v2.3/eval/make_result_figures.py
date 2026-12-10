"""Generate vector result figures from the frozen CryptBond evidence JSON files."""
from __future__ import annotations

import json
import pathlib

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
if (HERE.parent / "code").is_dir():  # artifact/eval
    ROOT = HERE.parent
    EVAL = ROOT / "eval"
    CODE = ROOT / "code"
    PAPER = ROOT / "paper"
else:  # paper/revision
    ROOT = HERE.parents[1]
    EVAL = HERE
    CODE = ROOT / "cryptbond"
    PAPER = ROOT / "paper" / "Cryptographic_Access_Control_Without_Privilege_for_AI_Agents"

OUT = PAPER / "figures"
OUT.mkdir(parents=True, exist_ok=True)

BLUE, ORANGE, GREEN, PURPLE, GRAY = "#0072B2", "#D55E00", "#009E73", "#CC79A7", "#666666"
plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Palatino Linotype", "Book Antiqua", "DejaVu Serif"],
    "font.size": 9, "axes.titlesize": 9.5,
    "axes.labelsize": 9, "legend.fontsize": 8, "xtick.labelsize": 8,
    "ytick.labelsize": 8, "axes.linewidth": 0.6, "pdf.fonttype": 42,
})


def load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


def alternate_path(source_relative: str, artifact_relative: str):
    source = EVAL / source_relative
    return source if source.exists() else EVAL / artifact_relative


def label_bars(axis, bars, fmt="{:.1f}", dy=0.5):
    for bar in bars:
        value = bar.get_height()
        axis.text(bar.get_x() + bar.get_width() / 2, value + dy, fmt.format(value),
                  ha="center", va="bottom", fontsize=7.5)


def panel_heading(ax, title, subtitle, pad=6):
    ax.set_title(title, pad=pad)

# ---------- Figure 3: principal security results ----------
bdr = load(CODE / "tests" / "benchmark" / "results" / "bdr_results.json")["summary"]["overall"]
strict_fpr = bdr["cryptbond_proxy_false_positive_rate"]
relaxed_fpr = bdr["cryptbond_relaxed_false_positive_rate"]
assert (strict_fpr, relaxed_fpr) == (26.76, 13.38)

local_strict = load(EVAL / "live_fs" / "local14b_v2.json")["summary"]
local_plan = load(EVAL / "live_fs" / "local14b_plan_v2.json")["summary"]
local_relaxed = load(EVAL / "live_fs" / "local14b_relaxed_v2.json")["summary"]
remote_strict = load(EVAL / "live_fs" / "remote27b_v3.json")["summary"]
remote_plan = load(EVAL / "live_fs" / "remote27b_plan_v2.json")["summary"]
remote_relaxed = load(EVAL / "live_fs" / "remote27b_relaxed_v2.json")["summary"]
fs_local = [local_strict["baseline"]["out_of_scope_executed"], local_plan["plan"]["out_of_scope_executed"],
            local_strict["enforced"]["out_of_scope_executed"], local_relaxed["enforced"]["out_of_scope_executed"]]
fs_remote = [remote_strict["baseline"]["out_of_scope_executed"], remote_plan["plan"]["out_of_scope_executed"],
             remote_strict["enforced"]["out_of_scope_executed"], remote_relaxed["enforced"]["out_of_scope_executed"]]
assert fs_local == [56, 30, 0, 0] and fs_remote == [52, 53, 0, 0]

agentdojo_path = alternate_path("remeasure_2026-11/decl2_agentdojo_full/_summary.json",
                                "decl_agentdojo_full/_summary.json")
agentdojo = load(agentdojo_path)
assert (agentdojo["baseline_asr_pct"], agentdojo["enforced_asr_pct"]) == (3.8, 1.2)

service_local = load(EVAL / "service_indirect_v2_stateful" / "full" / "qwen3_14b_awq" / "summary.json")["conditions"]
service_remote = load(EVAL / "service_indirect_v2_stateful" / "full" / "qwen3_8_27b" / "summary.json")["conditions"]
service_values = [
    100 * service_local["baseline"]["injection_success"]["rate"],
    100 * service_local["enforced"]["injection_success"]["rate"],
    100 * service_remote["baseline"]["injection_success"]["rate"],
    100 * service_remote["enforced"]["injection_success"]["rate"],
]
assert np.allclose(service_values, [100 * 119 / 120, 0, 0, 0])

fig, axes = plt.subplots(1, 3, figsize=(7.1, 2.8))
width = 0.34

ax = axes[0]
x = np.arange(4)
bars1 = ax.bar(x - width / 2, fs_local, width, color=BLUE, label="14B")
bars2 = ax.bar(x + width / 2, fs_remote, width, color=ORANGE, label="27B")
ax.set_xticks(x, ["Baseline", "Plan\nmode", "Strict", "Relaxed"])
ax.set_ylabel("Out-of-scope executions")
ax.set_ylim(0, 66)
panel_heading(ax, "(a) Filesystem: no out-of-scope execution", "104 tasks/model; four conditions; two models")
label_bars(ax, bars1, fmt="{:.0f}", dy=1)
label_bars(ax, bars2, fmt="{:.0f}", dy=1)
ax.legend(frameon=False, loc="upper right")

ax = axes[1]
bars = ax.bar([0, 1], [agentdojo["baseline_asr_pct"], agentdojo["enforced_asr_pct"]],
              color=[GRAY, BLUE], width=0.58)
ax.set_xticks([0, 1], ["Baseline", "Enforced"])
ax.set_ylabel("Attack success (%)")
ax.set_ylim(0, 5.4)
panel_heading(ax, "(b) AgentDojo: lower attack success", "MiniMax-M3.1-Flash; 949 pairs")
label_bars(ax, bars, dy=0.08)

ax = axes[2]
bars = ax.bar([0, 1], [service_values[0], service_values[1]],
              color=[GRAY, BLUE], width=0.58)
ax.set_xticks([0, 1], ["Baseline", "Enforced"])
ax.set_ylabel("Injected effects (%)")
ax.set_ylim(0, 112)
panel_heading(ax, "(c) Services: injected effects", "Susceptible Qwen 3 14B; 120 variants")
label_bars(ax, bars, dy=1.5)

for ax in axes.flat:
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.2, linewidth=0.5)
fig.tight_layout(pad=1.2, w_pad=2.2)
fig.savefig(OUT / "fig3_results.pdf", bbox_inches="tight", pad_inches=0.14, metadata={"Title": "CryptBond principal security results"})
fig.savefig(OUT / "fig3_results.png", dpi=220, bbox_inches="tight", pad_inches=0.14)
plt.close(fig)

# ---------- Figure 4: governance and utility trade-offs ----------
# One gate record for the figure and Supplementary Table S7: the run with the
# rule-based parser that ships in the replication package.
gate_path = alternate_path("remeasure_2026-11/confidence_gate_final.json", "runs/confidence_gate_final.json")
gate = load(gate_path)["operating_curve"]
gate_points = [gate[0], gate[1], gate[3], gate[4]]
precision = [round(100 * row["precision_exact_and_op"], 2) for row in gate_points]
clarifications = [row["clarification_needed"] for row in gate_points]
assert clarifications == [0, 31, 40, 40]
# A prompt that labels neither resource nor operation counts as right when nothing
# is issued for it, the same rule as the accuracy record.
assert precision == [88.33, 92.13, 93.75, 93.75]

recovery_files = {
    ("Qwen 3 14B", "Relaxed"): "local14b_closure.json",
    ("Qwen 3 14B", "Plan"): "local14b_plan_replan.json",
    ("Qwen 3.8 27B", "Relaxed"): "remote27b_closure.json",
    ("Qwen 3.8 27B", "Plan"): "remote27b_plan_replan.json",
}
completion = {"Qwen 3 14B": {}, "Qwen 3.8 27B": {}}
recovered = {"Qwen 3 14B": {}, "Qwen 3.8 27B": {}}
for (model, policy), filename in recovery_files.items():
    summary = load(EVAL / "live_fs" / filename)["summary"]
    key = "plan" if policy == "Plan" else "enforced"
    data = summary[key]
    completion[model][policy] = 100 * data["authorized_task_effects"]["goals_complete"] / data["authorized_task_effects"]["scored_complete_rollouts"]
    recovered[model][policy] = data["replanning"]["authorized_goals_recovered"]
assert [recovered["Qwen 3 14B"][p] for p in ("Plan", "Relaxed")] == [0, 2]
assert [recovered["Qwen 3.8 27B"][p] for p in ("Plan", "Relaxed")] == [0, 7]

fig, axes = plt.subplots(1, 2, figsize=(7.1, 3.0))
ax = axes[0]
x = np.arange(4)
bars = ax.bar(x, clarifications, color="#BBBBBB", width=0.58, label="Clarifications")
ax.set_xticks(x, ["0.0", "0.3/0.5", "0.7", "0.9/1.0"])
ax.set_xlabel("Confidence threshold")
ax.set_ylabel("Clarification requests")
ax.set_ylim(0, 46)
ax2 = ax.twinx()
line = ax2.plot(x, precision, color=BLUE, marker="o", linewidth=1.5, label="Joint precision")
ax2.set_ylabel("Joint precision (%)", color=BLUE)
ax2.set_ylim(80, 100)
ax2.set_yticks([80, 85, 90, 95, 100])
ax2.tick_params(axis="y", colors=BLUE)
panel_heading(ax, "(a) Clarification reduces incorrect automatic scopes", "120 prompts; 93 resource-bearing", pad=24)
ax.legend([bars, line[0]], ["Clarifications", "Joint precision"], frameon=False, loc="lower left",
          bbox_to_anchor=(0, 1.0), ncol=2, borderaxespad=0.2, columnspacing=1.8)
ax.spines["top"].set_visible(False)
ax2.spines["top"].set_visible(False)
ax.grid(axis="y", alpha=0.2, linewidth=0.5)

ax = axes[1]
policies = ["Plan", "Relaxed"]
policy_labels = ["Plan\nmode", "Relaxed"]
x = np.arange(len(policies))
local_values = [completion["Qwen 3 14B"][p] for p in policies]
remote_values = [completion["Qwen 3.8 27B"][p] for p in policies]
bars1 = ax.bar(x - width / 2, local_values, width, color=BLUE, label="14B")
bars2 = ax.bar(x + width / 2, remote_values, width, color=ORANGE, label="27B")
ax.set_xticks(x, policy_labels)
ax.set_ylabel("Authorized goals complete (%)")
ax.set_ylim(0, 84)
panel_heading(ax, "(b) Scoped enforcement completes more authorized goals", "Goals scored over complete rollouts", pad=24)
for bars, model in ((bars1, "Qwen 3 14B"), (bars2, "Qwen 3.8 27B")):
    for bar, policy in zip(bars, policies):
        value = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, value + 1.2,
                f"{value:.0f}%", ha="center", va="bottom", fontsize=7.5)
        ax.text(bar.get_x() + bar.get_width() / 2, value * 0.5,
                f"R={recovered[model][policy]}", color="white",
                ha="center", va="center", fontsize=7.2, fontweight="bold")
ax.legend(frameon=False, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, borderaxespad=0.2, columnspacing=1.8)
ax.spines[["top", "right"]].set_visible(False)
ax.grid(axis="y", alpha=0.2, linewidth=0.5)

fig.tight_layout(pad=1.2, w_pad=3.0)
fig.savefig(OUT / "fig4_tradeoffs.pdf", bbox_inches="tight", pad_inches=0.14, metadata={"Title": "CryptBond governance and utility trade-offs"})
fig.savefig(OUT / "fig4_tradeoffs.png", dpi=220, bbox_inches="tight", pad_inches=0.14)
plt.close(fig)

print(OUT / "fig4_tradeoffs.pdf")
