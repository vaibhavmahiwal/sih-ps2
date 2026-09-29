"""Demo leak: a screen capture of the officer's reader, built on the station.

It reproduces what Print Screen captures while an officer reads a released
copy: the page image exactly as /api/officer/view serves it (150 dpi, shown
1:1), the reader's faint name stamp over the page, the page scrolled partly
out of view, and the surrounding app frame. Only the demo "Simulate a leak"
path uses it; real evidence arrives as a file the investigator files.
"""
import io

import fitz
import numpy as np
import PIL.Image as PILImage
import PIL.ImageDraw as ImageDraw
import PIL.ImageFont as ImageFont

SCREEN = (1920, 1080)
PAPER, INK, RULE, SHOAL = (247, 246, 241), (20, 33, 43), (205, 208, 204), (221, 230, 234)


def _font(size):
    try:
        return ImageFont.load_default(size=size)
    except TypeError:          # Pillow without FreeType sizing
        return ImageFont.load_default()


def _stamp(page: PILImage.Image, label: str) -> PILImage.Image:
    """The reader's veil: the viewer's name and Navy ID, tiled, rotated -24
    degrees, at 7% opacity over the page (officer.html .page .veil)."""
    W, H = page.size
    lay = PILImage.new("L", (W * 2, H * 2), 0)
    d = ImageDraw.Draw(lay)
    f = _font(20)
    text = "  ".join(label.upper())          # the veil's wide letter-spacing
    step_x = int(d.textlength(text, font=f)) + 60
    for row, y in enumerate(range(0, H * 2, 150)):
        for x in range(-step_x, W * 2, step_x):
            d.text((x + (row % 2) * step_x // 2, y), text, fill=255, font=f)
    lay = lay.rotate(24, resample=PILImage.BICUBIC).crop((W // 2, H // 2, W // 2 + W, H // 2 + H))
    a = np.asarray(page.convert("RGB"), dtype=np.float64)
    m = (np.asarray(lay, dtype=np.float64) / 255.0 * 0.07)[..., None]
    ink = np.array(INK, dtype=np.float64)
    return PILImage.fromarray(np.clip(a * (1 - m) + ink * m, 0, 255).astype("uint8"))


def reader_screen_capture(pdf_bytes: bytes, label: str, page: int = 0,
                          scroll: int = 150) -> bytes:
    """PNG of a full-screen capture of the reader showing `page`, scrolled
    `scroll` px into it."""
    with fitz.open(stream=pdf_bytes, filetype="pdf") as d:
        img = PILImage.open(io.BytesIO(d[page].get_pixmap(dpi=150).tobytes("png"))).convert("RGB")
    img = _stamp(img, label)
    shot = PILImage.new("RGB", SCREEN, PAPER)
    g = ImageDraw.Draw(shot)
    f, fb = _font(15), _font(18)
    # reader pane: the page tray, the page shown 1:1 and scrolled into
    x0 = 360 + (SCREEN[0] - 360 - img.width) // 2
    g.rectangle((x0 - 22, 60, x0 + img.width + 22, SCREEN[1]), fill=SHOAL)
    y0 = 60 + 22 - scroll
    g.rectangle((x0 + 4, y0 + 6, x0 + img.width + 4, y0 + img.height + 6), fill=(196, 206, 211))
    shot.paste(img, (x0, y0))
    # app frame on top: title bar and document list
    g.rectangle((0, 0, SCREEN[0], 59), fill=PAPER)
    g.line((0, 59, SCREEN[0], 59), fill=INK, width=2)
    g.text((24, 20), "TRACESEAL  |  OFFICER", fill=INK, font=fb)
    g.text((SCREEN[0] - 260, 20), label, fill=INK, font=f)
    g.rectangle((0, 60, 358, SCREEN[1]), fill=PAPER)
    g.line((359, 60, 359, SCREEN[1]), fill=INK, width=2)
    g.text((18, 84), "Documents", fill=INK, font=fb)
    for i in range(3):
        y = 130 + i * 76
        g.rectangle((12, y, 348, y + 62), outline=RULE, width=1, fill=(255, 255, 255))
        g.rectangle((24, y + 14, 250, y + 26), fill=(214, 217, 214))
        g.rectangle((24, y + 36, 170, y + 46), fill=(228, 230, 227))
    buf = io.BytesIO()
    shot.save(buf, "PNG")
    return buf.getvalue()
