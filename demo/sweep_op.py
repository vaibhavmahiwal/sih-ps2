"""Operating-point sweep on the REAL demo page: alpha × variance-threshold,
measuring array->JPEG30 z, PSNR, and cell count. Picks the product config."""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import PIL.Image as PILImage

from app.core.watermark import PageGeometry, bits_to_signs, psnr, render_page_gray

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_demo import fitz_make_pdf

rng = np.random.default_rng(7)
PN = rng.bytes(32)


def jpeg30_z(wm_arr, geo, mu, sd):
    buf = io.BytesIO()
    PILImage.fromarray(wm_arr.astype("uint8")).save(buf, "JPEG", quality=30)
    a = np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)
    diffs = geo.diffs(a)
    signs = bits_to_signs(PN, geo.n)
    return round((float((diffs * signs).mean()) - mu) / sd, 2)


def null_calib(geo, clean):
    d0 = geo.diffs(clean)
    lrng = np.random.default_rng(99)
    fps = [float((d0 * bits_to_signs(lrng.bytes(32), geo.n)).mean()) for _ in range(24)]
    return float(np.mean(fps)), max(float(np.std(fps)), 1e-9)


clean = render_page_gray(fitz_make_pdf(), 0, 150)
print(f"page {clean.shape}, alpha x varthr sweep (array->JPEG30 z, PSNR, cells)")
print(f"{'alpha':>6} {'varthr':>7} {'z_jpeg30':>9} {'psnr':>6} {'cells':>6}")
best = None
for varthr in (25, 15, 8):
    import app.core.watermark as W
    old = W.VAR_THRESHOLD
    W.VAR_THRESHOLD = varthr
    geo = PageGeometry(clean)
    mu, sd = null_calib(geo, clean)
    for alpha in (10, 14, 18, 24):
        wm = geo.embed(clean, PN, alpha, "additive")
        z = jpeg30_z(wm, geo, mu, sd)
        p = psnr(clean, wm)
        print(f"{alpha:>6} {varthr:>7} {z:>9} {p:>6.1f} {geo.n:>6}")
        if best is None or (z >= 6.5 and p > best[1]):
            best = (alpha, p, varthr, z)
    W.VAR_THRESHOLD = old
print("\nbest:", best)
