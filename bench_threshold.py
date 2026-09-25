#!/usr/bin/env python3
"""Threshold validation for the forensic tracer (v2.1 Change 4).
Measures: FP distribution over 2000 wrong-session PNs, FN survival after attacks,
and margin over second-best candidate in a 50-session pool.
"""
import io, json
import numpy as np
import PIL.Image as PILImage

def dct_matrix(N=8):
    n = np.arange(N); k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M

M8 = dct_matrix(8)
MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]
rng = np.random.default_rng(42)

def dct2_blocks(gray):
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    D = np.einsum('ij,bjkl,lm->bikm', M8, b, M8)
    return D.transpose(0, 2, 1, 3)

def idct2_blocks(coef):
    D = coef.transpose(0, 2, 1, 3)
    rec = np.einsum('ij,bjkl,lm->bikm', M8.T, D, M8.T)
    B, _, Wb, _ = rec.shape
    return rec.reshape(B * 8, Wb * 8)

def block_variance(gray):
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    return b.var(axis=(1, 3))

def make_test_page(w=1024, h=1408):
    img = np.full((h, w), 245.0)
    rng2 = np.random.default_rng(7)
    for _ in range(70):
        y = rng2.integers(40, h - 60); x = rng2.integers(40, w - 240)
        ln = rng2.integers(80, 400)
        img[y:y + 9, x:x + ln] = rng2.integers(0, 90)
    return img

def embed(gray, pn, alpha, mask):
    D = dct2_blocks(gray)
    rows, cols = np.where(mask)
    n = len(rows)
    f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n)])
    f2 = f1[:, ::-1]
    bits = np.array([pn[i % len(pn)] for i in range(n)])
    signs = np.where(bits, 1.0, -1.0)
    c1 = D[rows, cols, f1[:, 0], f1[:, 1]]
    c2 = D[rows, cols, f2[:, 0], f2[:, 1]]
    avg = (c1 + c2) / 2
    delta = signs * (alpha / 2)
    D[rows, cols, f1[:, 0], f1[:, 1]] = avg + delta
    D[rows, cols, f2[:, 0], f2[:, 1]] = avg - delta
    return np.clip(idct2_blocks(D), 0, 255), n

def per_cell_diffs(gray, mask):
    D = dct2_blocks(gray)
    rows, cols = np.where(mask)
    n = len(rows)
    f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n)])
    f2 = f1[:, ::-1]
    return D[rows, cols, f1[:, 0], f1[:, 1]] - D[rows, cols, f2[:, 0], f2[:, 1]]

def z_scores(diffs, pn_list):
    """z of correlation for each candidate PN (sign pattern) against the cell diffs."""
    out = []
    for pn in pn_list:
        signs = np.where(np.array([pn[i % len(pn)] for i in range(len(diffs))]), 1.0, -1.0)
        out.append(float((diffs * signs).mean()))
    return np.array(out)

page = make_test_page()
mask = block_variance(page) > 25.0
alpha = 10
wm, n_cells = embed(page, rng.integers(0, 2, 256).astype(bool), alpha, mask)

# --- FP: 2000 wrong-session PNs on the watermarked image ---
diffs = per_cell_diffs(wm, mask)
fp_pns = [rng.integers(0, 2, 256).astype(bool) for _ in range(2000)]
fp_scores = z_scores(diffs, fp_pns)

# normalize: null distribution mean/std -> z
mu, sd = fp_scores.mean(), fp_scores.std()
fp_z = (fp_scores - mu) / sd

# --- FN: attacks on the true watermark ---
true_pn = fp_pns[0]  # arbitrary; recompute honestly: embed a fresh PN
wm2, _ = embed(page, true_pn, alpha, mask)
diffs2 = per_cell_diffs(wm2, mask)

def from_pil(p):
    return np.asarray(p.convert("L"), dtype=np.float64)

def to_pil(a):
    return PILImage.fromarray(a.astype(np.uint8))

def attack_z(img_arr):
    d = per_cell_diffs(img_arr, mask)
    signs = np.where(np.array([true_pn[i % len(true_pn)] for i in range(len(d))]), 1.0, -1.0)
    s = float((d * signs).mean())
    return (s - mu) / sd

buf = io.BytesIO(); to_pil(wm2).save(buf, "JPEG", quality=60)
z60 = attack_z(from_pil(PILImage.open(buf)))
buf = io.BytesIO(); to_pil(wm2).save(buf, "JPEG", quality=30)
z30 = attack_z(from_pil(PILImage.open(buf)))
p = to_pil(wm2); p2 = p.resize((int(p.width*.75), int(p.height*.75))).resize(p.size)
zr = attack_z(from_pil(p2))

# --- margin over second-best: pool of 50 enrolled sessions, true is #17 ---
pool = [rng.integers(0, 2, 256).astype(bool) for _ in range(50)]
pool[17] = true_pn
scores_pool = z_scores(diffs2, pool)
pool_z = (scores_pool - mu) / sd
order = np.argsort(pool_z)[::-1]
margin = pool_z[order[0]] - pool_z[order[1]]

R = {
    "cells": int(mask.sum()),
    "fp_trials": 2000,
    "fp_z_mean": round(float(fp_z.mean()), 3),
    "fp_z_std": round(float(fp_z.std()), 3),
    "fp_z_max_abs": round(float(np.abs(fp_z).max()), 2),
    "fp_exceed_6sigma": int((np.abs(fp_z) >= 6).sum()),
    "true_z_clean": round(float((float((diffs2 * np.where(np.array([true_pn[i % len(true_pn)] for i in range(len(diffs2))]), 1.0, -1.0)).mean()) - mu) / sd), 1),
    "true_z_jpeg60": round(float(z60), 1),
    "true_z_jpeg30": round(float(z30), 1),
    "true_z_resize75": round(float(zr), 1),
    "pool_size": 50,
    "best_vs_second_margin_sigma": round(float(margin), 1),
}
print(json.dumps(R, indent=1))
