"""Minimal, dependency-free PDF writer (no reportlab/fpdf available in this
sandbox and no network to install one). Implements just enough of the PDF
1.4 spec to lay out formatted text across pages: Helvetica/Helvetica-Bold/
Courier built-in fonts, word-wrapped paragraphs, headings, bullet/number
indents, simple code blocks, and a title page. Validated by opening the
output with Python's own PDF structure checks (see tools/md_to_pdf.py).
"""
import zlib


PAGE_W, PAGE_H = 595.28, 841.89  # A4 in points
MARGIN_L, MARGIN_R, MARGIN_T, MARGIN_B = 50, 50, 60, 50
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

# Built-in PDF core-14 font metrics (AFM widths/1000 em) -- enough subset for
# word-wrap math. Falls back to a fixed average width for unmapped chars.
_HELV_WIDTHS = {
    " ": 278, "!": 278, '"': 355, "#": 556, "$": 556, "%": 889, "&": 667, "'": 191, "(": 333, ")": 333,
    "*": 389, "+": 584, ",": 278, "-": 333, ".": 278, "/": 278, "0": 556, "1": 556, "2": 556, "3": 556,
    "4": 556, "5": 556, "6": 556, "7": 556, "8": 556, "9": 556, ":": 278, ";": 278, "<": 584, "=": 584,
    ">": 584, "?": 556, "@": 1015, "[": 278, "\\": 278, "]": 278, "^": 469, "_": 556, "`": 333, "{": 334,
    "|": 260, "}": 334, "~": 584,
}
for _c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
    _HELV_WIDTHS[_c] = 667
for _c in "abcdefghijklmnopqrstuvwxyz":
    _HELV_WIDTHS[_c] = 556
_HELV_WIDTHS.update({"i": 222, "l": 222, "j": 222, "f": 278, "t": 278, "r": 333, "I": 278, "m": 833, "w": 722})


def text_width(s, size, bold=False, mono=False):
    if mono:
        return len(s) * size * 0.6
    total = 0
    for ch in s:
        w = _HELV_WIDTHS.get(ch, 600 if bold else 556)
        total += w
    return total / 1000.0 * size


def wrap_text(s, max_width, size, bold=False, mono=False):
    words = s.split(" ")
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if text_width(trial, size, bold, mono) <= max_width or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def pdf_escape(s):
    return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


class PDF:
    def __init__(self):
        self.pages = []       # list of list-of-ops (content stream text per page)
        self._cur_ops = []
        self.y = PAGE_H - MARGIN_T
        self._new_page()

    def _new_page(self):
        if self._cur_ops:
            self.pages.append(self._cur_ops)
        self._cur_ops = []
        self.y = PAGE_H - MARGIN_T

    def ensure_space(self, needed):
        if self.y - needed < MARGIN_B:
            self._new_page()

    def hr(self):
        self.ensure_space(14)
        self.y -= 8
        self._cur_ops.append(f"0.78 0.85 0.91 RG 0.8 w {MARGIN_L} {self.y:.1f} m {PAGE_W-MARGIN_R} {self.y:.1f} l S")
        self.y -= 10

    def text_line(self, s, size=10.5, font="F1", indent=0, color=(0.1, 0.14, 0.19), gap=4, link=None):
        self.ensure_space(size + gap)
        self.y -= size
        r, g, b = color
        safe = pdf_escape(s)
        self._cur_ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg BT /{font} {size:.1f} Tf "
                              f"{MARGIN_L+indent:.1f} {self.y:.1f} Td ({safe}) Tj ET")
        self.y -= gap

    def paragraph(self, s, size=10.5, bold=False, mono=False, indent=0, color=(0.11, 0.14, 0.19), gap=5):
        font = "F3" if mono else ("F2" if bold else "F1")
        for line in wrap_text(s, CONTENT_W - indent, size, bold, mono):
            self.text_line(line, size=size, font=font, indent=indent, color=color, gap=1.5)
        self.y -= gap

    def heading(self, s, level=1, new_page=False):
        if new_page:
            self._new_page()
        sizes = {1: 18, 2: 14, 3: 11.5, 4: 10.5}
        colors = {1: (0.04, 0.15, 0.27), 2: (0.04, 0.15, 0.27), 3: (0.07, 0.19, 0.36), 4: (0.2, 0.2, 0.2)}
        size = sizes.get(level, 10.5)
        self.ensure_space(size + 16)
        self.y -= 6
        if level == 3:
            self.ensure_space(size + 10)
            self._cur_ops.append(f"0.93 0.95 0.98 rg {MARGIN_L-4:.1f} {self.y-size+2:.1f} {CONTENT_W+8:.1f} {size+8:.1f} re f")
            self._cur_ops.append(f"0.12 0.53 0.9 RG 2 w {MARGIN_L-4:.1f} {self.y-size+2:.1f} m {MARGIN_L-4:.1f} {self.y+size-2:.1f} l S")
        self.paragraph(s, size=size, bold=True, color=colors.get(level, (0.1, 0.1, 0.1)), gap=10 if level <= 2 else 6)
        if level <= 2:
            self.y -= 2
            self._cur_ops.append(f"0.79 0.84 0.91 RG 0.8 w {MARGIN_L} {self.y:.1f} m {PAGE_W-MARGIN_R} {self.y:.1f} l S")
            self.y -= 10

    def code_block(self, lines, indent=14):
        size = 8.6
        pad = 6
        total_h = len(lines) * (size + 2.6) + pad * 2
        self.ensure_space(min(total_h, PAGE_H - MARGIN_T - MARGIN_B))
        box_top = self.y
        self.y -= pad
        start_y_for_box = self.y + pad
        for line in lines:
            self.ensure_space(size + 2.6)
            if self.y > box_top - 1:  # first line on a (possibly new) page: draw box top from here
                pass
            self.y -= size
            self._cur_ops.append(f"0.78 0.88 1.0 rg BT /F3 {size:.1f} Tf {MARGIN_L+indent:.1f} {self.y:.1f} Td "
                                  f"({pdf_escape(line[:200])}) Tj ET")
            self.y -= 2.6
        self.y -= pad
        box_bottom = self.y
        self._cur_ops.insert(0, f"0.06 0.1 0.18 rg {MARGIN_L+indent-6:.1f} {box_bottom:.1f} "
                              f"{CONTENT_W-indent+12:.1f} {box_top-box_bottom:.1f} re f")
        self.y -= 6

    def table(self, headers, rows, col_widths=None):
        size = 8.8
        n = len(headers)
        if not col_widths:
            col_widths = [CONTENT_W / n] * n
        row_h = size + 7
        def draw_row(cells, y, bold=False, bg=None):
            x = MARGIN_L
            if bg:
                self._cur_ops.append(f"{bg[0]:.3f} {bg[1]:.3f} {bg[2]:.3f} rg {MARGIN_L:.1f} {y-row_h+2:.1f} {CONTENT_W:.1f} {row_h:.1f} re f")
            for cell, w in zip(cells, col_widths):
                lines = wrap_text(str(cell), w - 6, size, bold)
                font = "F2" if bold else "F1"
                color = (1, 1, 1) if bold else (0.1, 0.1, 0.1)
                cy = y - size
                for ln in lines[:3]:
                    self._cur_ops.append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg BT /{font} {size:.1f} Tf "
                                          f"{x+3:.1f} {cy:.1f} Td ({pdf_escape(ln)}) Tj ET")
                    cy -= size + 1.5
                x += w
        self.ensure_space(row_h * 2)
        self.y -= 4
        draw_row(headers, self.y, bold=True, bg=(0.04, 0.15, 0.27))
        self.y -= row_h
        for idx, row in enumerate(rows):
            self.ensure_space(row_h)
            if self.y - row_h < MARGIN_B:
                self._new_page()
            draw_row(row, self.y, bg=(0.96, 0.97, 0.98) if idx % 2 else None)
            self.y -= row_h
        self.y -= 8

    def title_page(self, title, subtitle, warning, meta):
        self._new_page()
        self.y = PAGE_H - 280
        self.paragraph(title, size=30, bold=True, color=(0.04, 0.15, 0.27), gap=10)
        self.paragraph(subtitle, size=14, color=(0.3, 0.3, 0.3), gap=24)
        self.ensure_space(30)
        self._cur_ops.append(f"0.29 0.08 0.08 rg {MARGIN_L:.1f} {self.y-22:.1f} {text_width(warning,11,True)+28:.1f} 28 re f")
        self._cur_ops.append(f"1 0.71 0.71 rg BT /F2 11 Tf {MARGIN_L+14:.1f} {self.y-15:.1f} Td ({pdf_escape(warning)}) Tj ET")
        self.y -= 50
        for line in meta:
            self.paragraph(line, size=10, color=(0.4, 0.45, 0.5), gap=4)

    def finish(self):
        if self._cur_ops:
            self.pages.append(self._cur_ops)
            self._cur_ops = []
        return self._build()

    def _build(self):
        objs = []  # list of bytes, index 0 unused (PDF objects are 1-indexed)
        objs.append(b"")

        def add(obj_bytes):
            objs.append(obj_bytes)
            return len(objs) - 1

        font_ids = {}
        font_defs = [
            ("F1", "Helvetica"), ("F2", "Helvetica-Bold"), ("F3", "Courier"),
        ]
        for name, base in font_defs:
            fid = add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} >>".encode())
            font_ids[name] = fid

        page_ids = []
        content_ids = []
        for ops in self.pages:
            stream = "\n".join(ops).encode("latin-1", "replace")
            compressed = zlib.compress(stream)
            cid = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(compressed) + compressed + b"\nendstream")
            content_ids.append(cid)

        pages_obj_id = len(objs)  # reserve; filled after we know kid ids
        objs.append(b"")

        for cid in content_ids:
            resources = b"<< /Font << " + b" ".join(f"/{n} {fid} 0 R".encode() for n, fid in font_ids.items()) + b" >> >>"
            page_bytes = (f"<< /Type /Page /Parent {pages_obj_id} 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                           f"/Resources ").encode() + resources + f" /Contents {cid} 0 R >>".encode()
            pid = add(page_bytes)
            page_ids.append(pid)

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objs[pages_obj_id] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

        catalog_id = add(f"<< /Type /Catalog /Pages {pages_obj_id} 0 R >>".encode())

        out = bytearray()
        out += b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
        offsets = [0] * len(objs)
        for i in range(1, len(objs)):
            offsets[i] = len(out)
            out += f"{i} 0 obj\n".encode() + objs[i] + b"\nendobj\n"
        xref_offset = len(out)
        out += f"xref\n0 {len(objs)}\n".encode()
        out += b"0000000000 65535 f \n"
        for i in range(1, len(objs)):
            out += f"{offsets[i]:010d} 00000 n \n".encode()
        out += (f"trailer\n<< /Size {len(objs)} /Root {catalog_id} 0 R >>\n"
                f"startxref\n{xref_offset}\nendofs\n").replace("endofs", "%%EOF").encode()
        return bytes(out)
