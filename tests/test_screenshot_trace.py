"""Image leaks: a page saved from the reader, a screen capture of the reader,
a capture forwarded as JPEG. The reader shows pages 1:1 on the 150-dpi grid,
so a capture keeps the mark; the tracer finds the page inside the capture
(app/core/relocate.py). Two officers open the same document, so every
attribution below is also a discrimination test."""
import io

import fitz
import numpy as np
import PIL.Image as PILImage
import PIL.ImageDraw as ImageDraw

from helpers import dev_release


def _setup(sys_tmp, demo_pdf):
    for rid in ("A", "B"):
        sys_tmp.enroll(rid)
    doc = sys_tmp.upload_document("p.pdf", demo_pdf)["doc_id"]
    for rid in ("A", "B"):
        sys_tmp.distribute(doc, rid)
    sys_tmp.decrypt_and_mark(doc, "A")
    r = sys_tmp.decrypt_and_mark(doc, "B")
    with open(f"{sys_tmp.users_dir}/{r['saved_as']}", "rb") as f:
        return doc, f.read()


def _reader_page(pdf_bytes, page):
    """Exactly what /api/officer/view/{name}/{page}.png serves."""
    with fitz.open(stream=pdf_bytes, filetype="pdf") as d:
        return PILImage.open(io.BytesIO(d[page].get_pixmap(dpi=150).tobytes("png"))).convert("RGB")


def _veil(img):
    """The reader's faint rotated name stamp (7% opacity) drawn over the page."""
    lay = PILImage.new("L", (img.width * 2, img.height * 2), 0)
    d = ImageDraw.Draw(lay)
    for y in range(0, lay.height, 60):
        for x in range(0, lay.width, 300):
            d.text((x + (y // 60 % 2) * 150, y), "OFFICER B  IN00000", fill=255)
    lay = lay.rotate(-24).crop((img.width // 2, img.height // 2,
                                img.width // 2 + img.width, img.height // 2 + img.height))
    a = np.asarray(img, dtype=np.float64)
    m = (np.asarray(lay, dtype=np.float64) / 255.0 * 0.07)[..., None]
    return PILImage.fromarray(np.clip(a * (1 - m) + 30 * m, 0, 255).astype("uint8"))


def _screen(page_img, scale=1.0, at=(340, -300), size=(1920, 1080)):
    """A full-screen capture: app frame around the page, page partly scrolled
    off the top, shown at `scale` device px per image px."""
    shot = PILImage.new("RGB", size, (221, 228, 226))
    ImageDraw.Draw(shot).rectangle((0, 0, size[0], 64), fill=(18, 38, 58))
    p = _veil(page_img)
    if scale != 1.0:
        p = p.resize((round(p.width * scale), round(p.height * scale)), PILImage.BICUBIC)
    shot.paste(p, at)
    return shot


def _bytes(img, fmt="PNG", q=None):
    b = io.BytesIO()
    img.save(b, fmt, **({"quality": q} if q else {}))
    return b.getvalue()


def _trace(sys_tmp, doc, data):
    return sys_tmp.trace_leak(data, doc_id=doc, case_id="T-IMG", release=dev_release(sys_tmp))


def _attributed_to_b(t):
    assert t["verdict"] == "ATTRIBUTED", t.get("best")
    assert t["best"]["recipient"] == "B"
    assert t["runner_up_z"] < 6.0


def test_saved_reader_page_is_attributed(sys_tmp, demo_pdf):
    """'Save image as' on page 2 of the reader: found on page 2, attributed."""
    doc, marked = _setup(sys_tmp, demo_pdf)
    t = _trace(sys_tmp, doc, _bytes(_reader_page(marked, 1)))
    _attributed_to_b(t)
    assert 1 in t["capture_geometry"]["pages"]
    assert t["best"]["z"] >= 20


def test_screen_capture_is_attributed(sys_tmp, demo_pdf):
    """Print Screen of the reader (PNG), the same capture sent as JPEG, and a
    capture on a 125% display-scaling laptop."""
    doc, marked = _setup(sys_tmp, demo_pdf)
    page = _reader_page(marked, 0)
    for data, floor in ((_bytes(_screen(page)), 20),
                        (_bytes(_screen(page), "JPEG", 75), 12),
                        (_bytes(_screen(page, scale=1.25)), 8)):
        t = _trace(sys_tmp, doc, data)
        _attributed_to_b(t)
        assert t["best"]["z"] >= floor, t["best"]


def test_capture_of_unmarked_page_accuses_nobody(sys_tmp, demo_pdf):
    """A capture of the clean original, and an unrelated picture: never ATTRIBUTED."""
    doc, _ = _setup(sys_tmp, demo_pdf)
    clean = _reader_page(demo_pdf, 0)
    t = _trace(sys_tmp, doc, _bytes(_screen(clean)))
    assert t["verdict"] == "UNATTRIBUTED"
    rng = np.random.default_rng(7)
    noise = PILImage.fromarray(rng.integers(0, 255, (900, 1400, 3), dtype=np.uint8))
    t = _trace(sys_tmp, doc, _bytes(noise, "JPEG", 80))
    assert t["verdict"] == "UNATTRIBUTED"


def test_shrunk_capture_is_not_attributed(sys_tmp, demo_pdf):
    """Stated limit: a capture shrunk to 65% has lost the mark. It comes back
    UNATTRIBUTED, never a wrong name."""
    doc, marked = _setup(sys_tmp, demo_pdf)
    t = _trace(sys_tmp, doc, _bytes(_screen(_reader_page(marked, 0), scale=0.65, at=(300, 80))))
    assert t["verdict"] == "UNATTRIBUTED"


def test_simulated_reader_capture_is_attributed(sys_tmp, demo_pdf):
    """The demo 'Screen capture of the reader' leak (a PNG of the reader with
    its name stamp and app frame) traces like a real capture."""
    import os
    doc, _ = _setup(sys_tmp, demo_pdf)
    copy = next(f for f in os.listdir(sys_tmp.users_dir) if f.startswith("B_"))
    leak = sys_tmp.simulate_leak(os.path.join(sys_tmp.users_dir, copy), "capture", "Officer B · B")
    assert leak.endswith(".png")
    with open(leak, "rb") as f:
        t = _trace(sys_tmp, doc, f.read())
    _attributed_to_b(t)
    assert t["best"]["z"] >= 20


def _other_pdf(pages=3):
    """A second, different document with another page count."""
    d = fitz.open()
    for p in range(pages):
        pg = d.new_page(width=612, height=792)
        pg.insert_text((54, 60), f"FLEET LOGISTICS ANNEX {p + 1}", fontsize=14, fontname="helv")
        for i in range(40):
            pg.insert_text((54, 90 + i * 16), f"line {i:02d} supply convoy berth schedule relay watch {p}-{i}",
                           fontsize=10, fontname="helv")
    return d.tobytes()


def test_trace_across_documents_with_different_page_counts(sys_tmp, demo_pdf):
    """Regression: with no document scope the tracer tests the leak against
    every document. A 3-page leak met a 2-page document and asked for a page
    the leak does not have (500 in the console). Now documents the leak does
    not show are skipped, for PDF and image leaks alike."""
    import os
    doc, _ = _setup(sys_tmp, demo_pdf)               # 2-page brief, A and B opened
    other = sys_tmp.upload_document("annex.pdf", _other_pdf())["doc_id"]
    for rid in ("A", "B"):
        sys_tmp.distribute(other, rid)
    r = sys_tmp.decrypt_and_mark(other, "A")
    with open(f"{sys_tmp.users_dir}/{r['saved_as']}", "rb") as f:
        leaked = f.read()
    t = sys_tmp.trace_leak(leaked, case_id="T-MULTI", release=dev_release(sys_tmp))
    assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "A" and t["doc_id"] == other
    # a capture of B's brief, traced with no scope, finds the brief
    copy = next(f for f in os.listdir(sys_tmp.users_dir) if f.startswith("B_") and doc in f)
    with open(os.path.join(sys_tmp.users_dir, copy), "rb") as f:
        shot = _bytes(_screen(_reader_page(f.read(), 0)))
    t = sys_tmp.trace_leak(shot, case_id="T-MULTI2", release=dev_release(sys_tmp))
    assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B" and t["doc_id"] == doc


def test_single_page_extracted_from_pdf_is_attributed(sys_tmp, demo_pdf):
    """Someone extracts page 2 of their copy into its own PDF: the page is
    found among the document's pages and scored as page 2."""
    doc, marked = _setup(sys_tmp, demo_pdf)
    src = fitz.open(stream=marked, filetype="pdf")
    one = fitz.open()
    one.insert_pdf(src, from_page=1, to_page=1)
    t = _trace(sys_tmp, doc, one.tobytes())
    _attributed_to_b(t)
    assert t["page_numbers"] in ([2], [1, 2])


def test_unrelated_file_says_why(sys_tmp, demo_pdf):
    """A PDF that shows no page of any document: UNATTRIBUTED, with the reason."""
    doc, _ = _setup(sys_tmp, demo_pdf)
    t = sys_tmp.trace_leak(_other_pdf(1), case_id="T-NONE", release=dev_release(sys_tmp))
    assert t["verdict"] == "UNATTRIBUTED"
    assert "does not show a page" in t["why"]


def test_tiny_crop_of_a_page(sys_tmp, demo_pdf):
    """A screenshot cropped to about 3% of the page (a few lines of text):
    still attributed. The same crop of the clean original accuses nobody."""
    doc, marked = _setup(sys_tmp, demo_pdf)
    box = (399, 419, 721, 621)                     # 322x202 px of the text block
    t = _trace(sys_tmp, doc, _bytes(_reader_page(marked, 0).crop(box)))
    _attributed_to_b(t)
    assert t["best"]["z"] >= 8
    t = _trace(sys_tmp, doc, _bytes(_reader_page(demo_pdf, 0).crop(box)))
    assert t["verdict"] == "UNATTRIBUTED"
