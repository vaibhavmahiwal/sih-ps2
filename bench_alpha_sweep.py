#!/usr/bin/env python3
"""Watermark operating-point search v2 — fixed orthonormal DCT, vectorized.

Find alpha where PSNR >= 38 dB (invisible) AND detection z-score vs 200
wrong-recipient PNs stays high through JPEG/resize/PDF-render attacks.
"""
import io, json
import numpy as np
import PIL.Image as PILImage

# ---------- orthonormal DCT-II matrix (symmetric: M @ a @ M.T inverts itself) ----------
def dct_matrix(N=8):
    n = np.arange(N)
    k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M

M8 = dct_matrix(8)

def dct2_blocks(gray):
    """2D DCT of every 8x8 block. Returns (H/8, W/8, 8, 8) = (blockY, blockX, coefY, coefX)."""
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    D = np.einsum('ij,bjkl,lm->bikm', M8, b, M8)  # (by, cy, bx, cx)
    return D.transpose(0, 2, 1, 3)                # -> (by, bx, cy, cx)

def idct2_blocks(coef):
    """Inverse of dct2_blocks."""
    D = coef.transpose(0, 2, 1, 3)                # back to (by, cy, bx, cx)
    rec = np.einsum('ij,bjkl,lm->bikm', M8.T, D, M8.T)
    B, _, Wb, _ = rec.shape
    return rec.reshape(B * 8, Wb * 8)

MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]
rng = np.random.default_rng(42)

def make_test_page(w=1024, h=1408):
    img = np.full((h, w), 245.0)
    rng2 = np.random.default_rng(7)
    for _ in range(70):
        y = rng2.integers(40, h - 60)
        x = rng2.integers(40, w - 240)
        ln = rng2.integers(80, 400)
        img[y:y + 9, x:x + ln] = rng2.integers(0, 90)
    return img

def block_variance(gray):
    """Variance of each 8x8 block -> (H/8, W/8)."""
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    return b.var(axis=(1, 3))

def embed(gray, pn, alpha, var_threshold=25.0):
    """Embed PN into mid-frequency DCT coefficient pairs of content blocks only."""
    D = dct2_blocks(gray)
    var = block_variance(gray)
    mask = var > var_threshold
    # coefficient pair index per content block
    n_cells = int(mask.sum())
    idx = np.where(mask)
    f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n_cells)])
    f2 = f1[:, ::-1]  # mirrored
    bits = np.array([pn[i % len(pn)] for i in range(n_cells)])
    signs = np.where(bits, 1.0, -1.0)

    rows, cols = idx
    c1 = D[rows, cols, f1[:, 0], f1[:, 1]]
    c2 = D[rows, cols, f2[:, 0], f2[:, 1]]
    avg = (c1 + c2) / 2
    delta = signs * (alpha / 2)
    D[rows, cols, f1[:, 0], f1[:, 1]] = avg + delta
    D[rows, cols, f2[:, 0], f2[:, 1]] = avg - delta

    out = idct2_blocks(D)
    return np.clip(out, 0, 255), n_cells

def per_cell_diffs(gray, mask):
    D = dct2_blocks(gray)
    rows, cols = np.where(mask)
    n = len(rows)
    f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n)])
    f2 = f1[:, ::-1]
    c1 = D[rows, cols, f1[:, 0], f1[:, 1]]
    c2 = D[rows, cols, f2[:, 0], f2[:, 1]]
    return c1 - c2

def detect(gray, pn, mask, n_fp=300):
    diffs = per_cell_diffs(gray, mask)
    signs_true = np.where(np.array([pn[i % len(pn)] for i in range(len(diffs))]), 1.0, -1.0)
    true_corr = float((diffs * signs_true).mean())
    signs_fp = 1 - 2 * rng.integers(0, 2, size=(n_fp, len(diffs)))
    fp = (signs_fp * diffs).mean(axis=1)
    z = (true_corr - fp.mean()) / max(fp.std(), 1e-9)
    return true_corr, fp.mean(), fp.std(), z

def to_pil(a):
    return PILImage.fromarray(a.astype(np.uint8))

def from_pil(p):
    return np.asarray(p.convert("L"), dtype=np.float64)

page = make_test_page()
var = block_variance(page)
mask = var > 25.0
pn = rng.integers(0, 2, size=256).astype(bool)

results = []
for alpha in [4, 6, 8, 10, 12]:
    wm, n_cells = embed(page, pn, alpha)
    psnr = 10 * np.log10(255**2 / max(np.mean((page - wm)**2), 1e-9))

    corr, fm, fs, z = detect(wm, pn, mask)

    buf = io.BytesIO(); to_pil(wm).save(buf, "JPEG", quality=60)
    _, _, _, z60 = detect(from_pil(PILImage.open(buf)), pn, mask)
    buf = io.BytesIO(); to_pil(wm).save(buf, "JPEG", quality=30)
    _, _, _, z30 = detect(from_pil(PILImage.open(buf)), pn, mask)
    p = to_pil(wm)
    p2 = p.resize((int(p.width*.75), int(p.height*.75))).resize(p.size)
    _, _, _, zr = detect(from_pil(p2), pn, mask)

    results.append({
        "alpha": alpha, "cells": n_cells, "psnr_db": round(psnr, 1),
        "z_clean": round(z, 1), "z_jpeg60": round(z60, 1),
        "z_jpeg30": round(z30, 1), "z_resize75": round(zr, 1),
    })

print(json.dumps(results, indent=1))
