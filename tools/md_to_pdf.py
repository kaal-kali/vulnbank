#!/usr/bin/env python3
"""Render the VulnBank docs (vulnerability mapping, checklist, Burp guide,
remediation guide, instructor walkthrough) into a single PDF using the
dependency-free tools/pdfwriter.py.

Usage:  python3 tools/md_to_pdf.py [output.pdf]
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pdfwriter import PDF  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SOURCES = [
    ("docs/VULNERABILITY_MAPPING.md", "Part 1 - Vulnerability Mapping and Walkthrough"),
    ("docs/PENTEST_CHECKLIST.md", "Part 2 - Penetration Testing Checklist"),
    ("docs/BURP_TESTING_GUIDE.md", "Part 3 - Burp Suite Testing Guide"),
    ("docs/REMEDIATION_GUIDE.md", "Part 4 - Remediation Guide"),
    ("instructor/INSTRUCTOR_WALKTHROUGH.md", "Part 5 - Instructor Walkthrough"),
]

# Core-14 PDF fonts are WinAnsi/Latin-1 only. Map common Unicode punctuation
# used in the docs to ASCII so nothing renders as '?'.
TRANSLIT = {
    "\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2026": "...", "\u2192": "->", "\u2190": "<-", "\u2194": "<->", "\u00d7": "x", "\u2265": ">=",
    "\u2264": "<=", "\u2260": "!=", "\u2713": "[x]", "\u2717": "[ ]", "\u2022": "*", "\u00a0": " ",
    "\u2500": "-", "\u2502": "|", "\u251c": "|", "\u2514": "`", "\u21c4": "<->", "\u2302": "",
}


def ascii_safe(s):
    for k, v in TRANSLIT.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


def strip_inline(s):
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", s)   # links -> text
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)            # bold markers
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"\1", s)   # italic markers
    s = s.replace("`", "")
    return ascii_safe(s)


def render_markdown(pdf, md_text, part_title):
    pdf.heading(part_title, level=1, new_page=True)
    lines = md_text.split("\n")
    i = 0
    first_h1_skipped = False
    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip()

        if line.strip().startswith("```"):
            i += 1
            buf = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(ascii_safe(lines[i].rstrip()))
                i += 1
            i += 1
            # dedent uniformly
            nonblank = [b for b in buf if b.strip()]
            pad = min((len(b) - len(b.lstrip()) for b in nonblank), default=0)
            buf = [b[pad:] for b in buf]
            # hard-wrap very long code lines so nothing runs off the page
            wrapped = []
            for b in buf:
                while len(b) > 92:
                    wrapped.append(b[:92])
                    b = "    " + b[92:]
                wrapped.append(b)
            pdf.code_block(wrapped)
            continue

        if not line.strip():
            i += 1
            continue

        if line.strip() == "---":
            pdf.hr()
            i += 1
            continue

        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            level = len(m.group(1))
            text = strip_inline(m.group(2))
            if level == 1 and not first_h1_skipped:
                first_h1_skipped = True   # the doc's own H1 duplicates the part title
                i += 1
                continue
            # bump levels down by one since each doc is nested under its part title
            pdf.heading(text, level=min(level + 1, 4) if level == 1 else level, new_page=(level == 2))
            i += 1
            continue

        # tables
        if "|" in line and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:-]+\|[\s:|-]+$", lines[i + 1]):
            headers = [strip_inline(c.strip()) for c in line.strip().strip("|").split("|")]
            i += 2
            rows = []
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                rows.append([strip_inline(c.strip()) for c in lines[i].strip().strip("|").split("|")])
                i += 1
            n = len(headers)
            # give wider share to longer columns
            lens = [max([len(h)] + [len(r[k]) if k < len(r) else 0 for r in rows]) for k, h in enumerate(headers)]
            total = sum(max(l, 6) for l in lens)
            from pdfwriter import CONTENT_W
            widths = [CONTENT_W * max(l, 6) / total for l in lens]
            pdf.table(headers, rows, widths)
            continue

        m = re.match(r"^(\s*)([-*])\s+(\[[ xX]\]\s+)?(.*)$", line)
        if m:
            indent = 14 + (len(m.group(1)) // 2) * 14
            box = m.group(3)
            bullet = "[ ] " if box and box.strip() == "[ ]" else ("[x] " if box else "- ")
            pdf.paragraph(bullet + strip_inline(m.group(4)), indent=indent, gap=2)
            i += 1
            continue

        m = re.match(r"^(\s*)(\d+)\.\s+(.*)$", line)
        if m:
            indent = 14 + (len(m.group(1)) // 3) * 14
            pdf.paragraph(f"{m.group(2)}. " + strip_inline(m.group(3)), indent=indent, gap=2)
            i += 1
            continue

        pdf.paragraph(strip_inline(line))
        i += 1


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "docs", "pdf", "VulnBank_Vulnerability_Walkthrough.pdf")
    pdf = PDF()
    pdf.title_page(
        "VulnBank",
        "OWASP Top 10:2025 - Complete Vulnerability Walkthrough",
        "INTENTIONALLY VULNERABLE - AUTHORIZED LOCAL TESTING ONLY",
        [
            "Contents:",
            "  Part 1 - Vulnerability Mapping and Walkthrough (every finding, 12-point template)",
            "  Part 2 - Penetration Testing Checklist",
            "  Part 3 - Burp Suite Testing Guide",
            "  Part 4 - Remediation Guide",
            "  Part 5 - Instructor Walkthrough",
            "",
            "Source repository: https://github.com/kaal-kali/vulnbank",
            "All users, accounts, balances and secrets in this document are fictional.",
        ],
    )
    for rel, title in SOURCES:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
            render_markdown(pdf, f.read(), title)
    data = pdf.finish()
    with open(out_path, "wb") as f:
        f.write(data)
    print(f"Wrote {out_path}: {len(data)} bytes, {len(pdf.pages)} pages")


if __name__ == "__main__":
    main()
