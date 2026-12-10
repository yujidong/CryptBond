"""Mark revised blocks for the reviewer copy.

The manuscript keeps a clean build for submission and a marked build for reviewers.
This script wraps the changed paragraphs in \\rev{...} and adds \\revmark to the
changed tables, so that the clean PDF stays uncoloured (TSC does not allow colour in
the manuscript) while the marked PDF shows every changed block in blue.
"""

import re
from pathlib import Path

TEX = Path(__file__).resolve().parent.parent / "Cryptographic_Access_Control_Without_Privilege_for_AI_Agents" / "bare_adv.tex"

PARAGRAPH_ANCHORS = [
    "The evaluation proceeds in two phases.",
    "The controlled benchmarks (first phase) run on",
    "Resource pattern matching carries the action-level defense",
    "In the second experiment, we test whether enforcement effectiveness",
    "All five models deviate on a substantial share",
    "Within the Qwen family, indirect injection rises",
    "Some responses contain no tool call",
    "Every false positive in every model follows",
    "The parser identifies the requested operation",
    "Two checks bound what the parser can promise",
    "For comparison, a plaintext allowlist",
    "Table~\\ref{tab:performance} presents microbenchmark results",
    "In the second evaluation phase, we validate",
    "We have presented CryptBond",
    "Evaluation across three levels",
]

TABLE_CAPTION_ANCHORS = [
    "Ablation study on the shared 280-action benchmark",
    "Multi-model generalization with structured tool calling",
    "Per-category BDR",
    "Classification of 424 out-of-scope actions",
    "Performance microbenchmarks",
]


def main() -> None:
    lines = TEX.read_text(encoding="utf-8").splitlines()
    wrapped = 0
    for anchor in PARAGRAPH_ANCHORS:
        for i, line in enumerate(lines):
            if anchor in line and not line.lstrip().startswith("\\rev{"):
                lines[i] = "\\rev{" + line + "}"
                wrapped += 1
                break

    marked_tables = 0
    for anchor in TABLE_CAPTION_ANCHORS:
        for i, line in enumerate(lines):
            if anchor in line:
                j = i
                while j >= 0 and "\\begin{table}" not in lines[j]:
                    j -= 1
                k = j
                while k < len(lines) and "\\centering" not in lines[k]:
                    k += 1
                if j >= 0 and k < len(lines) and "\\revmark" not in lines[k + 1]:
                    lines.insert(k + 1, "\\revmark")
                    marked_tables += 1
                break

    # The abstract is one block; mark it with a colour switch.
    for i, line in enumerate(lines):
        if line.strip() == "\\begin{abstract}":
            if "\\revmark" not in lines[i + 1]:
                lines.insert(i + 1, "\\revmark")
            break

    TEX.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrapped paragraphs: {wrapped}; marked tables: {marked_tables}")


if __name__ == "__main__":
    main()
