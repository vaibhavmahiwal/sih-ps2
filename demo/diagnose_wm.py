"""Diagnostic: where does detection signal die in the demo leak path?

Stages measured (fixed reference geometry, wrong-PN null, both embed modes):
  A. embed on rendered page -> JPEG-30 of the ARRAY directly (bench-style)
  B. embed -> mark_pdf -> re-render the PDF (clean forward/leak)
  C. embed -> mark_pdf -> re-render -> JPEG-30 (the demo leak)
  D. same as B/C at 144 dpi (exact 2x pt->px mapping, no fractional resampling)
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import PIL.Image as PILImage
import fitz

from app.core.watermark import (PageGeometry, Tracer, bits_to_signs, mark_pdf,
                                psnr, render_page_gray)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_demo import fitz_make_pdf

rng = np.random.default_rng(7)
PN = rng.bytes(32)
NULL = [rng.bytes(32) for _ in range(16)]


def z_of(leak, ref_geo, null_mu, null_sd, search=0):
    diffs = ref_geo.diffs(leak)
    signs = bits_to_signs(PN, ref_geo.n)
    true = float((diffs * signs).mean())
    return round((true - null_mu) / null_sd, 2)


def null_stats(ref_geo):
    d = ref_geo.diffs(np.zeros_like(np.zeros((ref_geo.mask.shape[0] * 8, ref_geo.mask.shape[1] * 8))))
    # null on the CLEAN page is more honest: use the clean page diffs
    return None


def measure(dpi, mode):
    pdf = fitz_make_pdf()
    clean = render_page_gray(pdf, 0, dpi)
    geo = PageGeometry(clean)
    pn = PN
    # null: wrong-PN correlations on the watermarked-then-attacked page differ,
    # so calibrate on clean page diffs (standard null calibration)
    d0 = geo.diffs(clean)
    fps = []
    lrng = np.random.default_rng(99)
    for _ in range(24):
        s = bits_to_signs(lrng.bytes(32), geo.n)
        fps.append(float((d0 * s).mean()))
    mu, sd = float(np.mean(fps)), max(float(np.std(fps)), 1e-9)

    signs = bits_to_signs(pn, geo.n)
    wm_arr = geo.embed(clean, pn, 10.0, mode)
    print(f"\n--- dpi={dpi} mode={mode} cells={geo.n} psnr={psnr(clean, wm_arr):.1f}dB ---")

    # A: JPEG-30 of the array directly
    buf = io.BytesIO(); PILImage.fromarray(wm_arr.astype("uint8")).save(buf, "JPEG", quality=30)
    a = np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)
    print("  A array->JPEG30 z:", z_of(a, geo, mu, sd))

    # B: PDF round-trip, clean
    marked_pdf, stats = mark_pdf(pdf, pn, 0, dpi, 10.0, mode)
    b = render_page_gray(marked_pdf, 0, dpi)
    print("  B pdf round-trip z:", z_of(b, geo, mu, sd), "shape", b.shape, "vs ref", clean.shape)

    # C: PDF round-trip + JPEG30
    buf = io.BytesIO(); PILImage.fromarray(b.astype("uint8")).save(buf, "JPEG", quality=30)
    c = np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)
    print("  C pdf->JPEG30 z:", z_of(c, geo, mu, sd))


if __name__ == "__main__":
    for dpi in (150, 144, 300):
        for mode in ("replace", "additive"):
            measure(dpi, mode)
