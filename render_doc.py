#!/usr/bin/env python3
"""Render ARCHITECTURE_V2.md to a clean PDF (PyMuPDF, styled text + simple tables)."""
import re
import fitz

SRC = "/Users/saarthaknigam/sih26237/ARCHITECTURE_V3.md"
OUT = "/Users/saarthaknigam/sih26237/TraceSeal_Architecture_V3_FULL.pdf"

NAVY = (0.05, 0.13, 0.29)
GRAY = (0.35, 0.38, 0.44)
ACCENT = (0.55, 0.15, 0.15)

doc = fitz.open()
W, H = 595, 842  # A4 points
M = 54           # margins
page = doc.new_page(width=W, height=H)
y = M

def newpage():
    global page, y
    page = doc.new_page(width=W, height=H)
    y = M

def ensure(h):
    global y
    if y + h > H - M:
        newpage()

def wrap(text, font, size, width):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if fitz.get_text_length(t, fontname=font, fontsize=size) <= width:
            cur = t
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines

def para(text, size=9.5, font="helv", color=(0, 0, 0), indent=0, gap=4, bold=False):
    global y
    if bold:
        font = "hebo"
    for ln in wrap(text, font, size, W - 2 * M - indent):
        ensure(size + 3)
        page.insert_text((M + indent, y), ln, fontname=font, fontsize=size, color=color)
        y += size + 3
    y += gap

def rule(color=NAVY, width=1.2):
    global y
    ensure(10)
    page.draw_line(fitz.Point(M, y), fitz.Point(W - M, y), color=color, width=width)
    y += 10

def code_block(lines):
    global y
    size = 7.6
    for ln in lines:
        ensure(size + 3)
        page.draw_rect(fitz.Rect(M - 4, y - size, W - M + 4, y + 3), color=None,
                       fill=(0.96, 0.97, 0.99))
        page.insert_text((M, y), ln, fontname="cour", fontsize=size, color=NAVY)
        y += size + 3
    y += 6

def table(rows, widths=None):
    global y
    rows = [r for r in rows if r.strip()]
    if not rows:
        return
    parsed = []
    for r in rows:
        cells = [c.strip() for c in r.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
            continue
        parsed.append(cells)
    if not parsed:
        return
    ncols = max(len(r) for r in parsed)
    parsed = [r + [""] * (ncols - len(r)) for r in parsed]
    # adaptive widths & font size for wide tables
    total = W - 2 * M
    if widths is None or len(widths) != ncols:
        w0 = max(70, int(total * (1.6 / (ncols + 1.6))))
        rest = total - w0
        widths = [w0] + [rest // (ncols - 1)] * (ncols - 1) if ncols > 1 else [total]
    size = 7.8 if ncols <= 3 else (7.0 if ncols == 4 else (6.3 if ncols == 5 else 5.8))
    x0s = [M + sum(widths[:i]) for i in range(len(widths))]
    for ri, cells in enumerate(parsed):
        wrapped = []
        hmax = 1
        for ci, c in enumerate(cells[: len(widths)]):
            f = "hebo" if ri == 0 else "helv"
            wl = wrap(c, f, size, widths[ci] - 8)
            wrapped.append(wl)
            hmax = max(hmax, len(wl))
        rh = hmax * (size + 2.2) + 4
        ensure(rh + 4)
        bg = (0.93, 0.95, 0.98) if ri == 0 else ((1, 1, 1) if ri % 2 else (0.985, 0.985, 0.99))
        page.draw_rect(fitz.Rect(M, y, W - M, y + rh), color=(0.8, 0.82, 0.88),
                       fill=bg, width=0.4)
        for ci, wl in enumerate(wrapped):
            f = "hebo" if ri == 0 else "helv"
            ty = y + size + 2
            for ln in wl:
                page.insert_text((x0s[ci] + 4, ty), ln, fontname=f, fontsize=size,
                                 color=NAVY if ri == 0 else (0, 0, 0))
                ty += size + 2.2
        y += rh
    y += 8

md = open(SRC, encoding="utf-8").read()
lines = md.split("\n")
i = 0
while i < len(lines):
    ln = lines[i]
    if ln.startswith("```"):
        block = []
        i += 1
        while i < len(lines) and not lines[i].startswith("```"):
            block.append(lines[i])
            i += 1
        code_block(block)
    elif ln.startswith("|"):
        block = []
        while i < len(lines) and lines[i].startswith("|"):
            block.append(lines[i])
            i += 1
        table(block)  # adaptive column widths
        continue
    elif ln.startswith("# "):
        para(ln[2:], size=15, font="hebo", color=NAVY, gap=2)
        rule()
    elif ln.startswith("## "):
        ensure(30)
        y += 6
        para(ln[3:], size=12, font="hebo", color=NAVY, gap=2)
        rule(color=(0.8, 0.82, 0.88), width=0.7)
    elif ln.startswith("### "):
        ensure(24)
        para(ln[4:], size=10.5, font="hebo", color=ACCENT, gap=4)
    elif ln.startswith("**") and ln.rstrip().endswith(("**",)):
        txt = re.sub(r"\*\*(.+?)\*\*", r"\1", ln)
        para(txt, size=9.5, font="hebo", gap=3)
    elif ln.strip() == "---":
        ensure(14)
        y += 4
        rule(color=(0.85, 0.86, 0.9), width=0.5)
    elif re.match(r"^\d+\.\s", ln):
        para(ln, indent=12, gap=2)
    elif ln.startswith("- "):
        para("•  " + ln[2:], indent=10, gap=2)
    elif ln.strip():
        txt = re.sub(r"\*\*(.+?)\*\*", r"\1", ln)
        txt = txt.replace("`", "")
        para(txt, gap=3)
    # blank lines: small gap
    elif ln.strip() == "":
        y += 3
    i += 1

# footer page numbers
for pno in range(len(doc)):
    p = doc[pno]
    p.insert_text((W / 2 - 10, H - 24), f"{pno + 1} / {len(doc)}",
                  fontname="helv", fontsize=8, color=GRAY)
p0 = doc[0]
p0.insert_text((M, H - 38), "TraceSeal v3 — SIH 2026 · SIH26237 · Consolidated Architecture (all 15 items closed)",
               fontname="helv", fontsize=7.5, color=GRAY)

doc.save(OUT)
print("saved:", OUT, "| pages:", len(doc))
