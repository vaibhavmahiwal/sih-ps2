#!/usr/bin/env python3
"""v2.2 fix validation:
FIX-1 (framing): PN derived from per-recipient ML-KEM shared secret (off-ledger).
  Demonstrate: knowing PN_B + full ledger gives no access to PN_A; attestation
  binds recipient to watermark via commitment; ledger leaks nothing.
FIX-3 (screenshots): FFT phase-correlation re-sync before DCT detection.
  Measure z for: integer shift + JPEG, scale+crop proxy, DPI change — with and without re-sync.
"""
import io, json, hashlib, hmac
import numpy as np
import PIL.Image as PILImage

# ---------------- crypto layer (real ML-KEM) ----------------
from kyber_py.ml_kem import ML_KEM_768

def hkdf(ikm, info, length=32, salt=b"TraceSeal-v2.2"):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:length]

# Authority + 3 recipients. Authority encapsulates per recipient -> ss_i (off-ledger).
doc = b"classified-pdf-bytes"
doc_hash = hashlib.sha256(doc).digest()
recipients = {}
for name in ["A", "B", "C"]:
    ek, dk = ML_KEM_768.keygen()
    ss_i, ct = ML_KEM_768.encaps(ek)          # authority side
    ss_r = ML_KEM_768.decaps(dk, ct)          # recipient side (same secret)
    assert ss_i == ss_r
    recipients[name] = {"ek": ek, "ss_authority": ss_i, "session_id": np.random.bytes(16)}

def pn_for(name):
    """PN_i,s = HKDF(ss_i, doc_hash || session_id). ss stays OFF the ledger."""
    r = recipients[name]
    return np.frombuffer(hkdf(r["ss_authority"], doc_hash + r["session_id"], 32), dtype=np.uint8)

def bits_to_signs(pn_bytes, n_cells):
    bits = np.unpackbits(np.frombuffer(pn_bytes, dtype=np.uint8))
    idx = np.arange(n_cells) % len(bits)
    return np.where(bits[idx] == 1, 1.0, -1.0)

# ---- framing attack simulation: B tries everything the ledger gives it ----
ledger_public = {n: {"session_id": r["session_id"].hex(), "doc_hash": doc_hash.hex()} for n, r in recipients.items()}
pn_B = pn_for("B")
pn_A = pn_for("A")

attempts = {}
# (a) B recomputes A's PN from public ledger values (no ss_A) -> wrong secret
fake = np.frombuffer(hkdf(pn_B, doc_hash + recipients["A"]["session_id"], 32), dtype=np.uint8)
attempts["derive_A_from_own_PN_as_key"] = float(np.corrcoef(
    np.unpackbits(fake)[:2048].astype(float), np.unpackbits(pn_A)[:2048].astype(float))[0, 1])
# (b) B knows A's session_id (public!) and tries HKDF with own secret
fake2 = np.frombuffer(hkdf(recipients["B"]["ss_authority"], doc_hash + recipients["A"]["session_id"], 32), dtype=np.uint8)
attempts["use_A_session_id_with_own_ss"] = float(np.corrcoef(
    np.unpackbits(fake2)[:2048].astype(float), np.unpackbits(pn_A)[:2048].astype(float))[0, 1])
# (c) correlation between the two genuine PNs (should be ~0)
attempts["genuine_PN_A_vs_PN_B_corr"] = float(np.corrcoef(
    np.unpackbits(pn_A)[:2048].astype(float), np.unpackbits(pn_B)[:2048].astype(float))[0, 1])
# (d) commitment check: ledger stores SHA256(PN || salt); inverting = 2^256
commitment_A = hashlib.sha256(pn_A.tobytes() + b"pn-salt").hexdigest()
attempts["commitment_stored"] = commitment_A[:16] + "..."
attempts["brute_force_bits"] = 256

# attestation: recipient signs commitment with own key (ML-DSA) -- reuse dilithium
from dilithium_py.ml_dsa import ML_DSA_65
pk_A, sk_A = ML_DSA_65.keygen()
att_payload = doc_hash + recipients["A"]["session_id"] + hashlib.sha256(pn_A.tobytes() + b"pn-salt").digest()
sig_A = ML_DSA_65.sign(sk_A, att_payload)
attempts["attestation_verifies"] = bool(ML_DSA_65.verify(pk_A, att_payload, sig_A))

# ---------------- watermark layer (same engine as v2.1, alpha=10) ----------------
def dct_matrix(N=8):
    n = np.arange(N); k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M
M8 = dct_matrix(8)
MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]
rng = np.random.default_rng(42)

def make_test_page(w=1024, h=1408):
    img = np.full((h, w), 245.0)
    r2 = np.random.default_rng(7)
    for _ in range(70):
        y = r2.integers(40, h - 60); x = r2.integers(40, w - 240)
        ln = r2.integers(80, 400)
        img[y:y + 9, x:x + ln] = r2.integers(0, 90)
    return img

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

page = make_test_page()
mask = block_variance(page) > 25.0
rows_m, cols_m = np.where(mask)
n_cells = len(rows_m)
f1 = np.array([MIDFREQ[i % len(MIDFREQ)] for i in range(n_cells)])
f2 = f1[:, ::-1]
signs_A = bits_to_signs(pn_A, n_cells)

def embed(gray, signs, alpha=10.0):
    D = dct2_blocks(gray)
    c1 = D[rows_m, cols_m, f1[:, 0], f1[:, 1]]
    c2 = D[rows_m, cols_m, f2[:, 0], f2[:, 1]]
    avg = (c1 + c2) / 2
    delta = signs * (alpha / 2)
    D[rows_m, cols_m, f1[:, 0], f1[:, 1]] = avg + delta
    D[rows_m, cols_m, f2[:, 0], f2[:, 1]] = avg - delta
    return np.clip(idct2_blocks(D), 0, 255)

def per_cell_diffs(gray):
    D = dct2_blocks(gray)
    return D[rows_m, cols_m, f1[:, 0], f1[:, 1]] - D[rows_m, cols_m, f2[:, 0], f2[:, 1]]

def raw_corr(gray):
    return float((per_cell_diffs(gray) * signs_A).mean())

# FP calibration for z (reuse: 800 wrong PNs, signs from random 32-byte keys)
wm = embed(page, signs_A)
fp = []
for _ in range(800):
    s = bits_to_signs(np.random.bytes(32), n_cells)
    fp.append(float((per_cell_diffs(wm) * s).mean()))
mu, sd = np.mean(fp), np.std(fp)

def z(gray):
    return (raw_corr(gray) - mu) / sd

def to_pil(a): return PILImage.fromarray(a.astype(np.uint8))
def from_pil(p): return np.asarray(p.convert("L"), dtype=np.float64)

# ---------------- FIX-3: phase-correlation re-sync ----------------
def phase_corr_shift(leak, ref):
    """Estimate integer translation (dy, dx) of leak relative to ref via FFT phase correlation."""
    F1 = np.fft.rfft2(ref - ref.mean())
    F2 = np.fft.rfft2(leak - leak.mean())
    R = F1 * np.conj(F2)
    R /= np.maximum(np.abs(R), 1e-9)
    corr = np.fft.irfft2(R, s=ref.shape)
    peak = np.unravel_index(np.argmax(corr), corr.shape)
    dy, dx = peak
    if dy > ref.shape[0] // 2: dy -= ref.shape[0]
    if dx > ref.shape[1] // 2: dx -= ref.shape[1]
    return -dy, -dx  # shift leak by this to align with ref

def resync(leak, ref, signs=None, max_search=3):
    """Phase-correlation gives the DISPLACEMENT; undo = negative displacement.
    Local search around the undo candidate, maximizing watermark correlation."""
    dy0, dx0 = phase_corr_shift(leak, ref)
    uy, ux = -dy0, -dx0  # undo direction
    best, best_shift = None, (0, 0)
    for dy in range(uy - max_search, uy + max_search + 1):
        for dx in range(ux - max_search, ux + max_search + 1):
            cand = np.roll(np.roll(leak, dy, axis=0), dx, axis=1)
            s = float((per_cell_diffs(cand) * signs).mean())
            if best is None or s > best:
                best, best_shift = s, (dy, dx)
    out = np.roll(np.roll(leak, best_shift[0], axis=0), best_shift[1], axis=1)
    return out, best_shift

H, W = page.shape
results = {"framing": attempts, "resync": []}

def eval_attack(name, img, resync_ref=page):
    z_raw = z(img)
    img2, shift = resync(img, resync_ref, signs=signs_A)
    z_fix = z(img2)
    results["resync"].append({"attack": name, "z_no_resync": round(z_raw, 1),
                              "z_resynced": round(z_fix, 1), "estimated_shift": list(shift)})

# attack 1: integer translation (the reviewer's exact 1-pixel-class kill) + JPEG
shifted = np.roll(np.roll(wm, 5, axis=0), 7, axis=1)
buf = io.BytesIO(); to_pil(shifted).save(buf, "JPEG", quality=60)
eval_attack("shift(5,7)+jpeg60", from_pil(PILImage.open(buf)))

# attack 2: screenshot proxy — 0.97 scale + crop 12px + jpeg55
p = to_pil(wm)
p2 = p.resize((int(p.width * 0.97), int(p.height * 0.97)))
p2 = p2.crop((12, 12, p2.width - 12, p2.height - 12))
buf = io.BytesIO(); p2.save(buf, "JPEG", quality=55)
sc = from_pil(PILImage.open(buf))
# scale back to page size for detection
sc_back = np.asarray(PILImage.fromarray(sc.astype(np.uint8)).resize((W, H)), dtype=np.float64)
eval_attack("scale0.97+crop12+jpeg55", sc_back)

# attack 3: screenshot proxy 2 — downscale render (different DPI) then upscale
p3 = to_pil(wm).resize((int(W * 0.8), int(H * 0.8))).resize((W, H))
buf = io.BytesIO(); p3.save(buf, "JPEG", quality=50)
eval_attack("dpi0.8+jpeg50", from_pil(PILImage.open(buf)))

print(json.dumps(results, indent=1, default=str))
