"""Render the Markdown response letter as a reviewer-facing LaTeX PDF source."""
from __future__ import annotations

import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
if (HERE.parent / "code").is_dir():  # artifact/eval
    ROOT = HERE.parent
    SOURCE = ROOT / "response-letter-v3.md"
    OUTPUT = ROOT / "Response_Letter.tex"
else:
    ROOT = HERE
    SOURCE = ROOT / "response-letter-v3.md"
    OUTPUT = ROOT / "Response_Letter.tex"


def escape(text: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$",
        "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
        "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(ch, ch) for ch in text)


def inline(text: str) -> str:
    text = escape(text)
    text = text.replace("–", "--").replace("—", "---")
    text = text.replace("→", r"$\rightarrow$").replace("×", r"$\times$")
    text = text.replace("≤", r"$\leq$").replace("≥", r"$\geq$")
    text = re.sub(r"\*\*([^*]+)\*\*", r"\\textbf{\1}", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"\\emph{\1}", text)
    text = re.sub(r"`([^`]+)`", r"\\texttt{\1}", text)
    return text


def table_rows(lines):
    return [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in lines]


def convert() -> str:
    raw = SOURCE.read_text(encoding="utf-8")
    m = re.search(r"^\*\*Title:\*\*\s*(.+?)\s*$", raw, re.M)
    title = inline(m.group(1)) if m else ""
    lines = raw.splitlines()
    start = lines.index("Dear Editor and Reviewers,")
    lines = lines[start:]
    out = [r"""\documentclass[11pt]{article}
\usepackage[a4paper,top=2.2cm,bottom=2.0cm,left=1.8cm,right=1.8cm]{geometry}
\usepackage[T1]{fontenc}
\usepackage{times}
\usepackage{xcolor,booktabs,longtable,array,enumitem}
\usepackage[most]{tcolorbox}
\usepackage[hidelinks]{hyperref}
\setlength{\parindent}{0pt}
\setlength{\parskip}{5pt}
\setlength{\emergencystretch}{2em}
\setlist{nosep}
\newcommand{\responseblue}{\color{blue!70!black}}
\begin{document}
\begin{center}
{\Large\bfseries Response to the Editor and Reviewers}\\[5pt]
{\bfseries Manuscript ID:} TSC-2026-04-0534\\[2pt]
{\bfseries Title:} __TITLE__\\[2pt]
{\bfseries Round:} Major revision
\end{center}
"""]
    out[0] = out[0].replace("__TITLE__", title)
    in_responses = False
    pending_response = False  # a reviewer comment box was emitted and awaits its "Response:" label
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:|-]+\|\s*$", lines[i + 1]):
            raw = [line]
            i += 2  # skip alignment row
            while i < len(lines) and lines[i].strip().startswith("|"):
                raw.append(lines[i])
                i += 1
            rows = table_rows(raw)
            ncols = len(rows[0])
            # each p-column adds 2 x \tabcolsep of padding on top of its own width
            if ncols == 2:
                widths = (0.26, 0.70)
                spec = "".join(
                    f">{{\\raggedright\\arraybackslash}}p{{\\dimexpr({w}\\textwidth)-2\\tabcolsep\\relax}}"
                    for w in widths
                )
            else:
                spec = "".join(
                    f">{{\\raggedright\\arraybackslash}}p{{\\dimexpr(0.98\\textwidth)/{ncols}-2\\tabcolsep\\relax}}"
                    for _ in range(ncols)
                )
            color = "\\responseblue" if in_responses else ""
            table_par = "\\setlength{\\parskip}{0pt}\\renewcommand{\\arraystretch}{0.9}" if ncols == 2 else ""
            out.append(f"{{\\scriptsize{color}{table_par}\n\\begin{{longtable}}{{{spec}}}\n\\toprule")
            for r, row in enumerate(rows):
                out.append(" & ".join(inline(cell) for cell in row) + r" \\")
                if r == 0:
                    out.append(r"\midrule\endhead")
            out.append("\\bottomrule\n\\end{longtable}}\n")
            continue
        if stripped.startswith("# "):
            title = stripped[2:].strip()
            if title == "Response to the Editor and Reviewers":
                i += 1
                continue
            in_responses = True
            out.append(f"\\section*{{{inline(title)}}}\n")
            i += 1
            continue
        if stripped.startswith("## "):
            out.append(f"\\subsection*{{{inline(stripped[3:].strip())}}}\n")
            i += 1
            continue
        if stripped.startswith("> "):
            comment = stripped[2:].strip()
            if comment.startswith("*") and comment.endswith("*"):
                comment = comment[1:-1]
            out.append(
                "\\begin{tcolorbox}[colbacktitle=black!60!white,colframe=black!60!white,"
                "colback=black!5!white,fonttitle=\\bfseries,title={Reviewer comment}]\n"
                f"\\itshape {inline(comment)}\n\\end{{tcolorbox}}\n"
                "\\vspace{0.1cm}\n"
            )
            pending_response = True
            i += 1
            continue
        if re.match(r"^\d+\.\s+", stripped):
            if pending_response:
                out.append("\\noindent\\underline{\\textbf{Response:}}\\par\\nopagebreak\n")
                pending_response = False
            out.append("{\\responseblue\\begin{enumerate}")
            while i < len(lines) and re.match(r"^\d+\.\s+", lines[i].strip()):
                item = re.sub(r"^\d+\.\s+", "", lines[i].strip())
                out.append(f"\\item {inline(item)}")
                i += 1
            out.append("\\end{enumerate}}\n")
            continue
        color = "\\responseblue" if in_responses else ""
        if pending_response:
            # the label and the first response paragraph form one paragraph that
            # cannot be broken after its first line
            out.append(
                f"{{\\clubpenalty=10000{color} \\noindent\\underline{{\\textbf{{Response:}}}}\\enspace "
                f"{inline(stripped)}\\par}}\n"
            )
            pending_response = False
        else:
            out.append(f"{{{color} {inline(stripped)}\\par}}\n")
        i += 1
    out.append("\\end{document}\n")
    return "\n".join(out)


if __name__ == "__main__":
    OUTPUT.write_text(convert(), encoding="utf-8")
    print(f"Wrote {OUTPUT}")
