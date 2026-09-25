#!/usr/bin/env python3
"""Real benchmarks for the TraceSeal v2 architecture doc.
1) PQC timings: ML-DSA-65 keygen/sign/verify, ML-KEM-768 keygen/encaps/decaps
2) DCT spread-spectrum watermark: embed -> JPEG/resize/screenshot attacks -> NCC detection

Note: alpha=10 throughout — the v3.1 doc operating point selected by bench_alpha_sweep.py.
The legacy default here was 14; aligned 25 Sep 2026 so every shipped script re-runs the
published numbers as-is.
"""
import time, io, os
import numpy as np
import fitz

R = {"pqc": {}, "wm": {}}

# ---------- 1. PQC ----------
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

msg = b"TraceSeal-attestation-2026"

def t(fn, n=20):
    fn()  # warmup
    s = time.perf_counter()
    for _ in range(n):
        out = fn()
    return (time.perf_counter() - s) / n * 1000, out

ms, (pk, sk) = t(lambda: ML_DSA_65.keygen())
R["pqc"]["mldsa65_keygen_ms"] = round(ms, 2)
ms, sig = t(lambda: ML_DSA_65.sign(sk, msg))
R["pqc"]["mldsa65_sign_ms"] = round(ms, 2)
ms, ok = t(lambda: ML_DSA_65.verify(pk, msg, sig))
R["pqc"]["mldsa65_verify_ms"] = round(ms, 3)
R["pqc"]["mldsa65_sig_bytes"] = len(sig)
R["pqc"]["mldsa65_pk_bytes"] = len(pk)
R["pqc"]["mldsa65_verify_ok"] = bool(ok)

ms, (ek, dk) = t(lambda: ML_KEM_768.keygen())
R["pqc"]["mlkem768_keygen_ms"] = round(ms, 2)
ms, (ss1, ct) = t(lambda: ML_KEM_768.encaps(ek))  # kyber-py returns (shared_secret, ct)
R["pqc"]["mlkem768_encaps_ms"] = round(ms, 2)
ms, ss2 = t(lambda: ML_KEM_768.decaps(dk, ct))
R["pqc"]["mlkem768_decaps_ms"] = round(ms, 3)
R["pqc"]["mlkem768_ct_bytes"] = len(ct)
R["pqc"]["mlkem768_ss_match"] = (ss1 == ss2)

# ---------- 2. Watermark robustness ----------
# DCT spread-spectrum on 8x8 blocks, mid-frequency band (like Cox et al., image-domain)
try:
    import cv2
    HAS_CV2 = True
except ImportError:
    HAS_CV2 = False

def dct_matrix(N=8):
    n = np.arange(N)
    k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M

_M8 = dct_matrix(8)

def dct2(a):
    # orthonormal 2D DCT-II (self-inverting: idct2 = dct2 with M.T)
    return _M8 @ a @ _M8.T

def idct2(A):
    return _M8.T @ A @ _M8

rng = np.random.default_rng(42)

def make_test_page(w=1000, h=1400):
    """Synthetic document-like grayscale page (text-like blocks) as image."""
    img = np.full((h, w), 245.0)
    rng2 = np.random.default_rng(7)
    for _ in range(60):  # text lines
        y = rng2.integers(50, h - 50)
        x = rng2.integers(40, w - 200)
        ln = rng2.integers(80, 350)
        img[y:y + 8, x:x + ln] = rng2.integers(0, 90)
    return img

MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]

def embed(img, key_bits, alpha=10.0):
    """Vectorized embed at the SAME fixed cells/frequencies the detector uses
    (rows_m/cols_m/F1 from the clean page) — indexing cannot desync."""
    signs = np.where(key_bits[np.arange(len(rows_m)) % len(key_bits)], 1.0, -1.0)
    D = _dct_blocks(img)
    c1 = D[rows_m, cols_m, F1[:, 0], F1[:, 1]]
    c2 = D[rows_m, cols_m, F2[:, 0], F2[:, 1]]
    avg = (c1 + c2) / 2
    delta = signs * (alpha / 2)
    D[rows_m, cols_m, F1[:, 0], F1[:, 1]] = avg + delta
    D[rows_m, cols_m, F2[:, 0], F2[:, 1]] = avg - delta
    return np.clip(_idct_blocks(D), 0, 255), len(rows_m)



page = make_test_page()
pn = rng.integers(0, 2, size=512).astype(bool)  # recipient PN sequence

# FIXED geometry (defined before embedding): mask + cell order come from the CLEAN
# reference page (what the real tracer holds); embed and detect share these arrays, so
# PN indexing cannot desync. (Same convention as bench_alpha_sweep/threshold/v31.)
_b0 = page.reshape(page.shape[0] // 8, 8, page.shape[1] // 8, 8).astype(np.float64)
MASK = _b0.var(axis=(1, 3)) > 25.0
rows_m, cols_m = np.where(MASK)
F1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(len(rows_m))])
F2 = F1[:, ::-1]

def _dct_blocks(gray):
    b = gray.reshape(gray.shape[0] // 8, 8, gray.shape[1] // 8, 8).astype(np.float64)
    return np.einsum('ij,bjkl,lm->bikm', _M8, b, _M8).transpose(0, 2, 1, 3)

def _idct_blocks(coef):
    D = coef.transpose(0, 2, 1, 3)
    rec = np.einsum('ij,bjkl,lm->bikm', _M8.T, D, _M8.T)
    B, _, Wb, _ = rec.shape
    return rec.reshape(B * 8, Wb * 8)

wm_img, n_cells = embed(page, pn, alpha=10.0)
R["wm"]["cells_embedded"] = n_cells
R["wm"]["psnr_db"] = round(10 * np.log10(255**2 / np.mean((page - wm_img)**2)), 1)

SIGNS_TRUE = np.where(pn[np.arange(len(rows_m)) % len(pn)], 1.0, -1.0)

def cell_diffs_fixed(img):
    D = _dct_blocks(img)
    return D[rows_m, cols_m, F1[:, 0], F1[:, 1]] - D[rows_m, cols_m, F2[:, 0], F2[:, 1]]

def ncc_score(img):
    """Detection statistic: mean of (DCT(f1)-DCT(f2)) weighted by the PN at fixed cells."""
    return float((cell_diffs_fixed(img) * SIGNS_TRUE).mean())

import PIL.Image as PILImage
def to_pil(arr):
    return PILImage.fromarray(arr.astype(np.uint8))

def from_pil(p):
    return np.asarray(p.convert("L"), dtype=np.float64)

true_score = ncc_score(wm_img)

# null distribution: 300 wrong-recipient PNs scored at the SAME fixed cells
Diffs_wm = cell_diffs_fixed(wm_img)
fp_scores = []
for _ in range(300):
    wrong_pn = rng.integers(0, 2, size=512).astype(bool)
    s = np.where(wrong_pn[np.arange(len(Diffs_wm)) % len(wrong_pn)], 1.0, -1.0)
    fp_scores.append(float((Diffs_wm * s).mean()))
mu, sd = float(np.mean(fp_scores)), max(float(np.std(fp_scores)), 1e-9)

def z_of(img):
    return (ncc_score(img) - mu) / sd

R["wm"]["score_true"] = round(true_score, 1)
R["wm"]["score_wrong_recipient"] = round(float(np.mean(fp_scores)), 1)
R["wm"]["z_clean"] = round((true_score - mu) / sd, 1)
R["wm"]["fp_max_abs_z"] = round(max(abs(s - mu) for s in fp_scores) / sd, 2)

# Attack 1: JPEG quality 60
buf = io.BytesIO(); to_pil(wm_img).save(buf, "JPEG", quality=60)
jpeg60 = from_pil(PILImage.open(buf))
R["wm"]["jpeg60_score"] = round(float(ncc_score(jpeg60)), 1)
R["wm"]["z_jpeg60"] = round(z_of(jpeg60), 1)

# Attack 2: JPEG quality 30
buf = io.BytesIO(); to_pil(wm_img).save(buf, "JPEG", quality=30)
jpeg30 = from_pil(PILImage.open(buf))
R["wm"]["jpeg30_score"] = round(float(ncc_score(jpeg30)), 1)
R["wm"]["z_jpeg30"] = round(z_of(jpeg30), 1)

# Attack 3: resize 75% then back (screenshot proxy)
p = to_pil(wm_img)
p2 = p.resize((int(p.width*0.75), int(p.height*0.75))).resize(p.size)
r75 = from_pil(p2)
R["wm"]["resize75_score"] = round(float(ncc_score(r75)), 1)
R["wm"]["z_resize75"] = round(z_of(r75), 1)

# Attack 4: screenshot proxy - render PDF page then re-capture at 110 DPI
doc = fitz.open()
pg = doc.new_page(width=612, height=792)
pix = fitz.Pixmap(fitz.csGRAY, fitz.IRect(0, 0, 1000, 1400), 0)
# simpler: put wm image into pdf and re-render at different dpi
imgbytes = to_pil(wm_img).tobytes()
pg = doc.new_page(width=612, height=792)
buf_png = io.BytesIO(); to_pil(wm_img).save(buf_png, "PNG")
pg.insert_image(fitz.Rect(36, 36, 576, 756), stream=buf_png.getvalue(), keep_proportion=True)
rend = pg.get_pixmap(dpi=110)
import numpy as _np
mode = "RGB" if rend.n == 3 else "L"
r_img = np.asarray(PILImage.frombytes(mode, (rend.width, rend.height), rend.samples).convert("L"), dtype=np.float64)
r_img = np.asarray(PILImage.fromarray(r_img.astype(np.uint8)).resize((1000, 1400)), dtype=np.float64)
R["wm"]["pdf_render110_score"] = round(float(ncc_score(r_img)), 1)
R["wm"]["z_pdf_render110"] = round(z_of(r_img), 1)

# margin analysis (z space)
R["wm"]["z_margin_over_fp"] = round(R["wm"]["z_clean"] - R["wm"]["fp_max_abs_z"], 1)

import json
print(json.dumps(R, indent=1))
