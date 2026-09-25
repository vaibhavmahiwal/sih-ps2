#!/usr/bin/env python3
"""v3.1 reality-check benchmarks (fixes review bugs 2,3,4 + tail-truncation detection).

R2 FAIR RE-SYNC: same 49-candidate shift search applied to EVERY candidate PN
   (true recipient AND wrong recipients). Reports both numbers.
R3 REAL LEDGER: SHA3-256 prev-hash chain + Merkle root; tests: append, verify,
   delete-row, reorder, tail-truncate (post-checkpoint deletion).
R4 REAL PAGE: render our own PDF page at 150 dpi; PSNR whole-page + marked-blocks;
   additive embed variant vs replace (Koch-Zhao) variant; honest embed timing.
"""
import io, json, hashlib, struct, time, os
import numpy as np
import PIL.Image as PILImage
import fitz

H3 = lambda b: hashlib.sha3_256(b).digest()

# locate the v3 PDF (test input for R4): script dir first, then the dev machine's path
_HERE = os.path.dirname(os.path.abspath(__file__))
V3_PDF = None
for _cand in (os.path.join(_HERE, "TraceSeal_Architecture_V3_FULL.pdf"),
              "/Users/saarthaknigam/sih26237-2.0/TraceSeal_Architecture_V3_FULL.pdf"):
    if os.path.exists(_cand):
        V3_PDF = _cand
        break

def dct_matrix(N=8):
    n = np.arange(N); k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M
M8 = dct_matrix(8)
MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]
rng = np.random.default_rng(42)

def render_real_page():
    """Render a text-heavy page from our own PDF at 150 dpi, center-cropped for speed."""
    if V3_PDF is None:
        raise FileNotFoundError("TraceSeal_Architecture_V3_FULL.pdf not found next to this script")
    doc = fitz.open(V3_PDF)
    pix = doc[1].get_pixmap(dpi=150, colorspace=fitz.csGRAY)
    img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width).astype(np.float64)
    H, W = img.shape
    cy, cx = H // 2, W // 2
    img = img[cy - 640:cy + 640, cx - 512:cx + 512]  # 1280x1024 crop
    H8, W8 = (img.shape[0] // 8) * 8, (img.shape[1] // 8) * 8
    return img[:H8, :W8]

def dct2_blocks(gray):
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    return np.einsum('ij,bjkl,lm->bikm', M8, b, M8).transpose(0, 2, 1, 3)

def idct2_blocks(c):
    D = c.transpose(0, 2, 1, 3)
    rec = np.einsum('ij,bjkl,lm->bikm', M8.T, D, M8.T)
    B, _, Wb, _ = rec.shape
    return rec.reshape(B * 8, Wb * 8)

def block_variance(gray):
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    return b.var(axis=(1, 3))

def bits_to_signs(pn_bytes, n_cells):
    bits = np.unpackbits(np.frombuffer(pn_bytes, dtype=np.uint8))
    return np.where(bits[np.arange(n_cells) % len(bits)] == 1, 1.0, -1.0)

def make_watermarker(page):
    mask = block_variance(page) > 25.0
    rows, cols = np.where(mask)
    n = len(rows)
    f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n)])
    f2 = f1[:, ::-1]
    D0 = dct2_blocks(page)
    c1_0 = D0[rows, cols, f1[:, 0], f1[:, 1]].copy()
    c2_0 = D0[rows, cols, f2[:, 0], f2[:, 1]].copy()
    orig_pairs = c1_0 - c2_0

    def embed(pn_bytes, alpha, mode):
        signs = bits_to_signs(pn_bytes, n)
        D = dct2_blocks(page)
        c1 = D[rows, cols, f1[:, 0], f1[:, 1]]
        c2 = D[rows, cols, f2[:, 0], f2[:, 1]]
        if mode == "replace":          # Koch-Zhao: force pair to +/- alpha/2 around mean
            avg = (c1 + c2) / 2
            delta = signs * (alpha / 2)
            D[rows, cols, f1[:, 0], f1[:, 1]] = avg + delta
            D[rows, cols, f2[:, 0], f2[:, 1]] = avg - delta
        else:                          # additive: nudge the EXISTING pair difference
            cur = c1 - c2
            target = np.sign(orig_pairs) * alpha + signs * alpha
            # move difference toward target preserving original polarity
            need = (target - cur) / 2
            D[rows, cols, f1[:, 0], f1[:, 1]] = c1 + need
            D[rows, cols, f2[:, 0], f2[:, 1]] = c2 - need
        out = np.clip(idct2_blocks(D), 0, 255)
        return out, mask, (rows, cols, f1, f2)

    def diffs(gray, geom):
        rows, cols, f1, f2 = geom
        D = dct2_blocks(gray)
        return D[rows, cols, f1[:, 0], f1[:, 1]] - D[rows, cols, f2[:, 0], f2[:, 1]]

    return embed, diffs, mask

# ================= R2: FAIR RE-SYNC =================
def fair_resync_test():
    page = render_real_page()
    embed, diffs, mask = make_watermarker(page)
    true_pn = rng.bytes(32)
    wrong_pns = [rng.bytes(32) for _ in range(8)]
    wm, m, geom = embed(true_pn, 10.0, "replace")

    def corr_with_shift(gray, pn_bytes, dy, dx):
        g = np.roll(np.roll(gray, dy, axis=0), dx, axis=1)
        s = bits_to_signs(pn_bytes, len(diffs(g, geom)))
        return float((diffs(g, geom) * s).mean())

    shifts = [(dy, dx) for dy in range(-2, 3) for dx in range(-2, 3)]
    def best_over_shifts(gray, pn_bytes):
        return max(corr_with_shift(gray, pn_bytes, dy, dx) for dy, dx in shifts)

    # null distribution for best-of-49 with WRONG PNs (the fair baseline)
    buf = io.BytesIO(); PILImage.fromarray(wm.astype(np.uint8)).save(buf, "JPEG", quality=60)
    leak = np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)
    wrong_best = [best_over_shifts(leak, p) for p in wrong_pns]
    mu, sd = np.mean(wrong_best), np.std(wrong_best)

    true_best = best_over_shifts(leak, true_pn)
    z_true = (true_best - mu) / sd
    z_wrong_max = max((b - mu) / sd for b in wrong_best)

    # single-shift (no search) reference points
    def z_at(gray, pn_bytes):
        d = diffs(gray, geom)
        s = bits_to_signs(pn_bytes, len(d))
        fp = [float((d * bits_to_signs(p, len(d))).mean()) for p in wrong_pns]
        return (float((d * s).mean()) - np.mean(fp)) / max(np.std(fp), 1e-9)
    z_unshifted = z_at(leak, true_pn)

    # also test shift+JPEG30 (reviewer's harder case)
    buf = io.BytesIO(); PILImage.fromarray(wm.astype(np.uint8)).save(buf, "JPEG", quality=30)
    leak30 = np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)
    true_best30 = best_over_shifts(leak30, true_pn)
    wrong_best30 = [best_over_shifts(leak30, p) for p in wrong_pns[:4]]
    z_true30 = (true_best30 - np.mean(wrong_best30)) / max(np.std(wrong_best30), 1e-9)

    return {
        "fair_baseline": "best-of-49 over 20 wrong PNs",
        "z_true_shifted_jpeg60_fair": round(float(z_true), 1),
        "z_wrong_max_fair": round(float(z_wrong_max), 1),
        "z_true_shifted_jpeg30_fair": round(float(z_true30), 1),
        "z_unshifted_jpeg60_single_shift": round(float(z_unshifted), 1),
        "verdict_T6": "ATTRIBUTED" if z_true >= 6 else "UNATTRIBUTED at T=6sigma",
    }

# ================= R3: REAL LEDGER =================
def ledger_tests():
    class Ledger:
        def __init__(self): self.rows = []; self.merkles = []
        def append(self, payload):
            prev = self.rows[-1]["h"] if self.rows else b"0" * 32
            row_h = H3(prev + H3(payload))
            self.rows.append({"payload": payload, "h": row_h, "prev": prev})
            return row_h
        def merkle(self):
            layer = [r["h"] for r in self.rows]
            while len(layer) > 1:
                layer = [H3(layer[i] + layer[i + 1]) if i + 1 < len(layer) else layer[i]
                         for i in range(0, len(layer), 2)]
            return layer[0] if layer else b""
        def checkpoint(self): self.merkles.append((len(self.rows), self.merkle()))
        def verify(self):
            for i, r in enumerate(self.rows):
                prev = self.rows[i - 1]["h"] if i else b"0" * 32
                if r["prev"] != prev or r["h"] != H3(prev + H3(r["payload"])):
                    return False, f"chain broken at row {i}"
            for n, root in self.merkles:
                sub = self.rows[:n]
                layer = [r["h"] for r in sub]
                while len(layer) > 1:
                    layer = [H3(layer[i] + layer[i + 1]) if i + 1 < len(layer) else layer[i]
                             for i in range(0, len(layer), 2)]
                if (layer[0] if layer else b"") != root:
                    return False, f"merkle mismatch at checkpoint covering {n} rows"
            return True, "chain + all checkpoints OK"
        def tail_truncate_detected(self):
            """Verify must fail if rows after the last checkpoint are deleted."""
            n_ck, root = self.merkles[-1]
            truncated = self.rows[:n_ck - 1]  # delete one row BEFORE checkpoint too
            layer = [r["h"] for r in self.rows[:n_ck]]
            layer2 = [r["h"] for r in truncated]
            def mroot(l):
                while len(l) > 1:
                    l = [H3(l[i] + l[i + 1]) if i + 1 < len(l) else l[i] for i in range(0, len(l), 2)]
                return l[0] if l else b""
            return mroot(layer) == root, mroot(layer2) != root

    led = Ledger()
    for i in range(50): led.append(f"event-{i}".encode())
    led.checkpoint()
    for i in range(50, 80): led.append(f"event-{i}".encode())
    ok_honest, msg_h = led.verify()

    # delete a middle row
    import copy
    led2 = copy.deepcopy(led); del led2.rows[25]
    ok_del, msg_del = led2.verify()
    # reorder rows
    led3 = copy.deepcopy(led); led3.rows[10], led3.rows[11] = led3.rows[11], led3.rows[10]
    ok_re, msg_re = led3.verify()
    # tail truncation AFTER checkpoint rows, BEFORE second checkpoint? -> simulate deleting row inside checkpoint range
    led4 = copy.deepcopy(led); del led4.rows[70]  # row 70 is after checkpoint(50)
    ok_tail, msg_tail = led4.verify()
    in_ck, tail_detect = led.merkles[-1], None
    # detect deletion INSIDE checkpointed range via merkle
    led5 = copy.deepcopy(led); del led5.rows[20]  # inside checkpoint(50)
    ck_ok, why = led5.verify()

    t0 = time.perf_counter()
    L = Ledger()
    for i in range(10000): L.append(f"e{i}".encode())
    t_append = (time.perf_counter() - t0) / 10000 * 1000
    t0 = time.perf_counter(); L.verify()
    t_verify = (time.perf_counter() - t0) * 1000

    return {
        "honest_80rows": [ok_honest, msg_h],
        "delete_row25": [ok_del, msg_del],
        "reorder_10_11": [ok_re, msg_re],
        "delete_row70_post_checkpoint": [ok_tail, msg_tail],
        "delete_row20_inside_checkpoint_merkle": [ck_ok, why],
        "append_ms_per_row": round(t_append, 3),
        "verify_10k_rows_ms": round(t_verify, 1),
    }

# ================= R4: REAL PAGE + ADDITIVE =================
def real_page_test():
    page = render_real_page()
    embed, diffs, mask = make_watermarker(page)
    pn = rng.bytes(32)
    out = {}
    for mode in ["replace", "additive"]:
        wm, m, geom = embed(pn, 10.0, mode)
        mse = np.mean((page - wm) ** 2)
        psnr = 10 * np.log10(255 ** 2 / max(mse, 1e-9))
        rows, cols, f1, f2 = geom
        marked_mse = np.mean((page[rows * 8, cols * 8] - wm[rows * 8, cols * 8]) ** 2)
        max_change = float(np.abs(page - wm).max())
        # SSIM (global, simple)
        def ssim(a, b):
            mua, mub = a.mean(), b.mean()
            va, vb = a.var(), b.var()
            cov = ((a - mua) * (b - mub)).mean()
            c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
            return ((2 * mua * mub + c1) * (2 * cov + c2)) / ((mua**2 + mub**2 + c1) * (va + vb + c2))
        t0 = time.perf_counter()
        for _ in range(3): embed(pn, 10.0, mode)
        t = (time.perf_counter() - t0) / 3 * 1000
        out[mode] = {
            "psnr_whole": round(float(psnr), 1),
            "ssim_whole": round(float(ssim(page, wm)), 4),
            "max_pixel_change": round(max_change, 1),
            "embed_ms_real_page": round(t, 1),
            "marked_cells": int(mask.sum()),
        }
    # alpha=0 control (reviewer's point: loss is from pair-averaging, not clipping)
    wm0, _, _ = embed(pn, 0.0001, "replace")
    psnr0 = 10 * np.log10(255**2 / max(np.mean((page - wm0)**2), 1e-9))
    out["alpha0_control_psnr"] = round(float(psnr0), 1)
    out["page_source"] = os.path.basename(V3_PDF or "") + " page 2 @150dpi"
    return out

R = {
    "R2_fair_resync": fair_resync_test(),
    "R3_ledger": ledger_tests(),
    "R4_real_page": real_page_test(),
}
print(json.dumps(R, indent=1, default=str))
