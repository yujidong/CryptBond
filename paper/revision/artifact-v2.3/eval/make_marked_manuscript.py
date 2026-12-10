"""Generate a sentence-level blue marked-up manuscript against the original source.

Existing revision wrappers are removed before comparison. Original sentences retained
verbatim remain black; inserted or substantively changed sentences are blue. New or
changed floats and headings remain marked at the block level.
"""
from __future__ import annotations

import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
if (HERE.parent / "code").is_dir():  # artifact/eval
    ROOT = HERE.parent
    PAPER = ROOT / "paper"
    CURRENT = PAPER / "bare_adv.tex"
    BASELINE = ROOT / "eval" / "baseline" / "original-bare-adv.tex"
else:  # paper/revision
    ROOT = HERE.parents[1]
    PAPER = ROOT / "paper" / "Cryptographic_Access_Control_Without_Privilege_for_AI_Agents"
    CURRENT = PAPER / "bare_adv.tex"
    BASELINE = ROOT / "paper" / "revision" / "original-bare-adv.tex"
OUTPUT = PAPER / "bare_adv_marked.tex"


def strip_rev_wrappers(text: str) -> str:
    """Remove \rev{...} wrappers while preserving balanced-brace contents."""
    result = []
    i = 0
    while i < len(text):
        if text.startswith(r"\rev{", i):
            start = i + len(r"\rev{")
            depth = 1
            j = start
            while j < len(text) and depth:
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            if depth == 0:
                result.append(text[start : j - 1])
                i = j
                continue
        result.append(text[i])
        i += 1
    return re.sub(r"\\revmark\s*", "", "".join(result))


def normalize(text: str) -> str:
    text = strip_rev_wrappers(text)
    text = re.sub(r"(?m)^\s*%.*$", "", text)
    text = re.sub(r"\s+", "", text)
    return text.replace("{", "").replace("}", "")


def wrap_argument(block: str, command: str) -> str:
    pattern = rf"(\\{command}\s*)\{{([^{{}}]*)\}}"
    if command == "title":
        return re.sub(
            pattern,
            lambda m: f"{m.group(1)}{{\\ifrevmarked\\color{{blue}}\\fi {m.group(2)}}}",
            block,
            count=1,
        )
    return re.sub(pattern, lambda m: f"{m.group(1)}{{\\rev{{{m.group(2)}}}}}", block, count=1)


def sentence_units(text: str) -> list[str]:
    """Split prose into sentences without breaking common abbreviations or references."""
    units = []
    start = 0
    for match in re.finditer(r"(?<=[.!?])(?=\s+(?:\\[A-Za-z]|[A-Z]))", text):
        end = match.start()
        if end > start:
            units.append(text[start:end])
        start = match.start()
    if start < len(text):
        units.append(text[start:])
    return [unit for unit in units if unit]


def mark_changed_sentences(block: str, baseline: str) -> tuple[str, bool]:
    changed = False
    marked = []
    for unit in sentence_units(block):
        leading = unit[: len(unit) - len(unit.lstrip())]
        core = unit[len(leading) :]
        # A unit with a raw comment character cannot be wrapped: a closing brace
        # placed after a comment would be commented out. Running headers and
        # template notes of this kind stay unmarked.
        if re.search(r"(?<!\\)%", core):
            marked.append(unit)
            continue
        if normalize(core) and normalize(core) not in baseline:
            marked.append(f"{leading}\\rev{{{core}}}")
            changed = True
        else:
            marked.append(unit)
    return "".join(marked), changed


def mark_block(block: str, baseline: str) -> tuple[str, bool]:
    stripped = block.strip()
    if not stripped or not normalize(stripped):
        return block, False
    if normalize(stripped) in baseline:
        return block, False

    if r"\IEEEtitleabstractindextext" in block:
        return block.replace(r"\begin{abstract}", "\\revmark\n\\begin{abstract}", 1), True

    if re.search(r"\\title\s*\{", block):
        return wrap_argument(block, "title"), True

    for command in ("section", "subsection"):
        if re.match(rf"\s*\\{command}\s*\{{", block):
            return wrap_argument(block, command), True

    env_match = re.match(r"\s*\\begin\{([^}]+)\}", block)
    if env_match:
        if r"\centering" in block:
            return block.replace(r"\centering", "\\centering\n\\revmark", 1), True
        return block.replace(env_match.group(0), env_match.group(0) + "\n\\revmark", 1), True

    # Itemized contributions and other non-sentence blocks remain block-level.
    if "\\begin{" in stripped or not sentence_units(stripped):
        return f"\\rev{{{stripped}}}", True
    return mark_changed_sentences(block, baseline)


def main() -> None:
    current = CURRENT.read_text(encoding="utf-8")
    baseline = normalize(BASELINE.read_text(encoding="utf-8"))
    start = current.index(r"\begin{document}") + len(r"\begin{document}")
    end = current.index(r"\bibliographystyle")
    prefix, body, suffix = current[:start], strip_rev_wrappers(current[start:end]), current[end:]

    chunks = re.split(r"(\n[ \t]*\n)", body)
    marked = []
    changed_units = 0
    for chunk in chunks:
        if not chunk.strip() or re.fullmatch(r"\n[ \t]*\n", chunk):
            marked.append(chunk)
            continue
        result, changed = mark_block(chunk, baseline)
        changed_units += int(changed)
        marked.append(result)

    output = prefix + "".join(marked) + suffix
    output = output.replace(
        r"\newcommand{\rev}[1]{\ifrevmarked\textcolor{blue}{#1}\else#1\fi}",
        r"\newcommand{\rev}[1]{\ifrevmarked{\color{blue}#1}\else#1\fi}",
    )
    OUTPUT.write_text(output, encoding="utf-8")
    print(f"Wrote {OUTPUT}")
    print(f"Changed text units or floats marked: {changed_units}")
    print(r"Compile with: pdflatex \"\def\MARKED{}\input{bare_adv_marked.tex}\"")


if __name__ == "__main__":
    main()
