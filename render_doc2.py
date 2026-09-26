#!/usr/bin/env python3
"""Renderer v2 — Unicode font (Arial Unicode) + markdown marker stripping.
Fixes BUG6: sigma/alpha/arrows/checkmarks print correctly; no literal ** or backticks.

Usage: render_doc2.py [SRC.md] [OUT.pdf] [footer text]
Defaults render the v3.1 architecture doc (kept for bench compatibility)."""
import re
import sys
import fitz

SRC = sys.argv[1] if len(sys.argv) > 1 else "/Users/saarthaknigam/sih26237-2.0/ARCHITECTURE_V3.1.md"
OUT = sys.argv[2] if len(sys.argv) > 2 else "/Users/saarthaknigam/sih26237-2.0/TraceSeal_Architecture_V3.1.pdf"
FOOTER = sys.argv[3] if len(sys.argv) > 3 else "TraceSeal v3.1 — SIH 2026 · SIH26237 · Post-Review Corrected Architecture"

UNI = "/System/Library/Fonts/Supplemental/Arial Unicode.ttf"
UNI_BOLD = "/System/Library/Fonts/Supplemental/Arial Bold.ttf"

NAVY = (0.05, 0.13, 0.29)
GRAY = (0.35, 0.38, 0.44)
ACCENT = (0.55, 0.15, 0.15)

# register fonts once
uni = fitz.Font(fontfile=UNI)
bold = fitz.Font(fontfile=UNI_BOLD)
uni_name = "UniS"
bold_name = "UniSB"
doc0 = fitz.open()
page0 = doc0.new_page()
page0.insert_font(fontname=uni_name, fontfile=UNI)
page0.insert_font(fontname=bold_name, fontfile=UNI_BOLD)
doc0.close()

doc = fitz.open()
W, H = 595, 842
M = 54
page = doc.new_page(width=W, height=H)
page.insert_font(fontname=uni_name, fontfile=UNI)
page.insert_font(fontname=bold_name, fontfile=UNI_BOLD)
y = M

def clean(text):
    """Strip markdown emphasis/backticks and normalize fancy quotes/dashes."""
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"(?<!\w)\*(.+?)\*(?!\w)", r"\1", text)
    text = text.replace("`", "").replace("“", '"').replace("”", '"')
    text = text.replace("‘", "'").replace("’", "'")
    return text

def tw(text, size, bold_f=False):
    f = bold if bold_f else uni
    return f.text_length(text, fontsize=size)

def wrap(text, size, width, bold_f=False):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if tw(t, size, bold_f) <= width:
            cur = t
        else:
            if cur: lines.append(cur)
            cur = w
    if cur: lines.append(cur)
    return lines or [""]

def newpage():
    global page, y
    page = doc.new_page(width=W, height=H)
    page.insert_font(fontname=uni_name, fontfile=UNI)
    page.insert_font(fontname=bold_name, fontfile=UNI_BOLD)
    y = M

def ensure(h):
    global y
    if y + h > H - M:
        newpage()

def para(text, size=9.5, is_bold=False, color=(0, 0, 0), indent=0, gap=4):
    global y
    fname = bold_name if is_bold else uni_name
    for ln in wrap(clean(text), size, W - 2 * M - indent, is_bold):
        ensure(size + 3)
        page.insert_text((M + indent, y), ln, fontname=fname, fontsize=size, color=color)
        y += size + 3
    y += gap

def rule(color=NAVY, width=1.2):
    global y
    ensure(10)
    page.draw_line(fitz.Point(M, y), fitz.Point(W - M, y), color=color, width=width)
    y += 10

def code_block(lines):
    global y
    size = 7.4
    for ln in lines:
        ensure(size + 3)
        page.draw_rect(fitz.Rect(M - 4, y - size, W - M + 4, y + 3), color=None,
                       fill=(0.96, 0.97, 0.99))
        page.insert_text((M, y), ln, fontname=uni_name, fontsize=size, color=NAVY)
        y += size + 3
    y += 6

def table(rows):
    global y
    rows = [r for r in rows if r.strip()]
    if not rows: return
    parsed = []
    for r in rows:
        cells = [clean(c.strip()) for c in r.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c): continue
        parsed.append(cells)
    if not parsed: return
    ncols = max(len(r) for r in parsed)
    parsed = [r + [""] * (ncols - len(r)) for r in parsed]
    total = W - 2 * M
    if ncols == 1: widths = [total]
    else:
        w0 = max(66, int(total * (1.7 / (ncols + 1.7))))
        widths = [w0] + [(total - w0) // (ncols - 1)] * (ncols - 1)
    size = 7.8 if ncols <= 3 else (7.0 if ncols == 4 else (6.3 if ncols == 5 else 5.9))
    x0s = [M + sum(widths[:i]) for i in range(len(widths))]
    for ri, cells in enumerate(parsed):
        wrapped, hmax = [], 1
        for ci, c in enumerate(cells[: len(widths)]):
            wl = wrap(c, size, widths[ci] - 8, ri == 0)
            wrapped.append(wl)
            hmax = max(hmax, len(wl))
        rh = hmax * (size + 2.4) + 4
        ensure(rh + 4)
        bg = (0.93, 0.95, 0.98) if ri == 0 else ((1, 1, 1) if ri % 2 else (0.985, 0.985, 0.99))
        page.draw_rect(fitz.Rect(M, y, W - M, y + rh), color=(0.8, 0.82, 0.88), fill=bg, width=0.4)
        for ci, wl in enumerate(wrapped):
            fname = bold_name if ri == 0 else uni_name
            ty = y + size + 2
            for ln in wl:
                page.insert_text((x0s[ci] + 4, ty), ln, fontname=fname, fontsize=size,
                                 color=NAVY if ri == 0 else (0, 0, 0))
                ty += size + 2.4
        y += rh
    y += 8

md = open(SRC, encoding="utf-8").read()
lines = md.split("\n")
i = 0
while i < len(lines):
    ln = lines[i]
    if ln.startswith("```"):
        block = []; i += 1
        while i < len(lines) and not lines[i].startswith("```"):
            block.append(lines[i]); i += 1
        code_block(block)
    elif ln.startswith("|"):
        block = []
        while i < len(lines) and lines[i].startswith("|"):
            block.append(lines[i]); i += 1
        table(block); continue
    elif ln.startswith("# "):
        para(ln[2:], size=15, is_bold=True, color=NAVY, gap=2); rule()
    elif ln.startswith("## "):
        ensure(30); y += 6
        para(ln[3:], size=12, is_bold=True, color=NAVY, gap=2)
        rule(color=(0.8, 0.82, 0.88), width=0.7)
    elif ln.startswith("### "):
        ensure(24); para(ln[4:], size=10.5, is_bold=True, color=ACCENT, gap=4)
    elif ln.strip() == "---":
        ensure(14); y += 4; rule(color=(0.85, 0.86, 0.9), width=0.5)
    elif re.match(r"^\s*[-*] \[x\] ", ln):
        para("☑  " + re.sub(r"^\s*[-*] \[x\] ", "", ln), indent=10, gap=2)
    elif re.match(r"^\s*[-*] \[ \] ", ln):
        para("☐  " + re.sub(r"^\s*[-*] \[ \] ", "", ln), indent=10, gap=2)
    elif re.match(r"^\s*[-*] ", ln):
        para("•  " + re.sub(r"^\s*[-*] ", "", ln), indent=10, gap=2)
    elif re.match(r"^\d+\.\s", ln):
        para(ln, indent=12, gap=2)
    elif ln.strip():
        para(ln, gap=3)
    else:
        y += 3
    i += 1

for pno in range(len(doc)):
    p = doc[pno]
    p.insert_text((W / 2 - 12, H - 24), f"{pno + 1} / {len(doc)}",
                  fontname=uni_name, fontsize=8, color=GRAY)
doc[0].insert_text((M, H - 38), FOOTER,
    fontname=uni_name, fontsize=7.5, color=GRAY)

# subset embedded fonts to used glyphs only (Arial Unicode is ~22 MB whole)
doc.subset_fonts()
doc.save(OUT, garbage=4, deflate=True)
import os
print("saved:", OUT, "| pages:", len(doc), "| size: %.1f MB" % (os.path.getsize(OUT) / 1e6))
