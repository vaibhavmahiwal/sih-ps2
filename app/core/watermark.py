"""TraceSeal watermark engine, scheme TS-WM2 (keyed coefficient pairs).

Embedding (per page, per session):
  * The 32-byte session PN (HKDF output, committed on the ledger) is expanded
    with SHAKE-256 into a NON-REPEATING keystream: every textured 8x8 block
    gets its own keyed choice of PAIRS_PER_BLOCK disjoint coefficient pairs
    out of the mid-frequency BAND, and every pair gets its own independent
    sign. Nothing tiles, so there is no repeated pattern to majority-vote.
  * The mark is ADDITIVE: pair (a, c) of block b moves by +-alpha_b/2 on each
    coefficient, i.e. the pair difference moves by +-alpha_b on top of the
    host difference. The host difference is not reset, so on text blocks the
    host itself masks the sign (v1 reset every difference to about
    -2a / 0 / +2a, which made the sign readable cell by cell).
  * Only textured blocks carry the mark (flat paper would expose it, and
    "clamp near-white to 255" removes anything there for free), and inside a
    block the pixel-domain mark is shaped by a headroom gain so saturated
    paper-white and solid-ink pixels are left untouched.

Detection (Tracer) is INFORMED: the tracer holds the clean reference render,
so it scores the residual (leak - reference) instead of the raw leak. The host
page cancels, which is where the margin comes from. For every candidate PN the
statistic is a Rademacher sum  z = sum_i s_i c_i / sqrt(sum_i c_i^2),  where
c_i is the (noise-weighted) residual projected on chip i and s_i is the
candidate's keystream sign. For a wrong PN the signs are independent of the
leak, so z has mean 0, variance 1, and by Hoeffding P(z >= t) <= exp(-t^2/2)
for ANY page content (t = 6 -> 1.5e-8). No sampled null calibration is needed.

Re-sync is content based: the leak is aligned to the reference by the
+-search px shift that minimises pixel SSE, chosen once per page before any
candidate is scored, so every candidate is scored at the same alignment
(fairness by construction, and no max-over-shifts inflation of the null).
"""
import hashlib
import io

import numpy as np
import fitz
import PIL.Image as PILImage


def _dct_matrix(N=8):
    n = np.arange(N)
    k = n.reshape((N, 1))
    M = np.sqrt(2.0 / N) * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    M[0, :] = np.sqrt(1.0 / N)
    return M


M8 = _dct_matrix(8)
SCHEME = "TS-WM2"
# Coefficient band the keyed pairs are drawn from: max(u,v) >= 5 and u+v <= 7
# (12 coefficients). Chosen by measurement (wm-scratch/sweep.py, spread.py):
#  * u+v <= 7 keeps the JPEG q30 quantisation steps small enough to carry the
#    mark (demo brief q30: z min 27.1 / median 28.3 over 20 sessions);
#  * max(u,v) >= 5 puts every coefficient above what a display downscale
#    passes (0.5x + blur, or a 1080-px-tall resample), so screenshot-class
#    leaks stay UNATTRIBUTED. Bands reaching down to u,v <= 4 traced the
#    exact-grid screenshot simulations at z 5-60 - a claim we do not make.
BAND = [(u, v) for u in range(8) for v in range(8) if max(u, v) >= 5 and u + v <= 7]
BAND_IDX = np.array([u * 8 + v for u, v in BAND])
PAIRS_PER_BLOCK = 6     # disjoint keyed pairs per textured block (<= len(BAND)//2)
ALPHA = 48.0            # max pair-difference amplitude (DCT units); the host caps
                        # below bind first on most chips (PSNR ~50.5 dB)
VAR_THRESHOLD = 25.0    # textured-block test on the clean reference
GAIN_RAMP = 24.0        # headroom ramp: gain = min(x, 255-x)/GAIN_RAMP, clipped
HOST_FRAC = 0.66        # chip amplitude <= HOST_FRAC * |clean host pair difference|
COEF_FRAC = 1.0         # each coefficient moves by <= COEF_FRAC * its own clean magnitude (0 = off)
GRAD_RAMP = 64.0        # edge ramp: gain *= (3x3 max-min)/GRAD_RAMP, clipped (0 = off)
T_SIGMA = 6.0
_DOMAIN = b"TraceSeal/WM2/"

# v1 constant kept for callers that still import it
MIDFREQ = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]


def _shake(pn_bytes: bytes, label: bytes, page_index: int, nbytes: int) -> bytes:
    h = hashlib.shake_256(_DOMAIN + label + b"/" + int(page_index).to_bytes(2, "big")
                          + b"/" + bytes(pn_bytes))
    return h.digest(nbytes)


def bits_to_signs(pn_bytes: bytes, n_cells: int, page_index: int = 0) -> np.ndarray:
    """PN -> n_cells independent +-1 signs (SHAKE-256 expansion, never tiled).
    v1 tiled the 256 PN bits across the page; that repetition is what made a
    single-copy majority vote recover the whole pattern."""
    raw = np.frombuffer(_shake(pn_bytes, b"signs", page_index, (n_cells + 7) // 8), dtype=np.uint8)
    bits = np.unpackbits(raw)[:n_cells]
    return np.where(bits == 1, 1.0, -1.0)


def _dct_blocks(gray):
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8).astype(np.float64)
    return np.einsum('ij,bjkl,lm->bikm', M8, b, M8).transpose(0, 2, 1, 3)


def _idct_blocks(coef):
    D = coef.transpose(0, 2, 1, 3)
    rec = np.einsum('ij,bjkl,lm->bikm', M8.T, D, M8.T)
    B, _, Wb, _ = rec.shape
    return rec.reshape(B * 8, Wb * 8)


def _dct_sel(gray, rows, cols):
    """DCT of the selected 8x8 blocks only -> (n, 8, 8)."""
    H, W = gray.shape
    b = gray.reshape(H // 8, 8, W // 8, 8)[rows, :, cols, :]  # (n, 8, 8)
    return np.einsum('ij,njl,ml->nim', M8, b.astype(np.float64), M8)


def render_page_gray(pdf_bytes: bytes, page_no: int = 0, dpi: int = 150) -> np.ndarray:
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    pix = doc[page_no].get_pixmap(dpi=dpi, colorspace=fitz.csGRAY)
    img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width)
    H8, W8 = (pix.height // 8) * 8, (pix.width // 8) * 8
    return img[:H8, :W8].astype(np.float64)


def _local_range(page: np.ndarray) -> np.ndarray:
    """3x3 morphological gradient (max - min) - edge strength per pixel."""
    p = np.pad(page, 1, mode="edge")
    H, W = page.shape
    stack = np.stack([p[dy:dy + H, dx:dx + W] for dy in range(3) for dx in range(3)])
    return stack.max(axis=0) - stack.min(axis=0)


def headroom_gain(page: np.ndarray) -> np.ndarray:
    """Pixel gain in [0, 1] = headroom x edge strength. Zero on saturated
    paper/ink (nothing to clamp away) AND zero on flat areas of any grey level
    (a flat grey fill would show the mark as a deviation from its own level,
    readable by a median filter). The mark lives on glyph edges, where the
    host itself is the mask."""
    head = np.clip(np.minimum(page, 255.0 - page) / GAIN_RAMP, 0.0, 1.0)
    if GRAD_RAMP <= 0:
        return head
    return head * np.clip(_local_range(page) / GRAD_RAMP, 0.0, 1.0)


class PageGeometry:
    """Fixed geometry from the CLEAN reference page, shared by embed and
    detect. Block selection and pixel gain depend only on the clean page; the
    per-block pair choice and signs depend on (PN, page index) and are
    generated per GRID block, so they never shift with the mask."""

    def __init__(self, page: np.ndarray, page_index: int = 0):
        page = np.asarray(page, dtype=np.float64)
        H, W = page.shape
        self.shape = (H, W)
        self.page_index = int(page_index)
        self.Hb, self.Wb = H // 8, W // 8
        b = page.reshape(self.Hb, 8, self.Wb, 8)
        self.mask = b.var(axis=(1, 3)) > VAR_THRESHOLD
        self.brows, self.bcols = np.where(self.mask)
        self.nb = len(self.brows)
        self.K = PAIRS_PER_BLOCK
        self.n = self.nb * self.K                      # chips (keyed pairs)
        self.rows = np.repeat(self.brows, self.K)      # per-chip block coords
        self.cols = np.repeat(self.bcols, self.K)
        g = headroom_gain(page)
        g = g.reshape(self.Hb, 8, self.Wb, 8) * self.mask[:, None, :, None]
        self.gain = g.reshape(H, W)
        self._gsel = self.gain.reshape(self.Hb, 8, self.Wb, 8)[self.brows, :, self.bcols, :]
        self._blk_ids = self.brows * self.Wb + self.bcols
        self._host = _dct_sel(page, self.brows, self.bcols).reshape(self.nb, 64)

    # ---- keyed chip layout -------------------------------------------------
    def chips(self, pn_bytes: bytes):
        """-> (fa, fc, signs), each (nb, K): flat coefficient indices of each
        keyed pair and its +-1 sign."""
        M = len(BAND)
        nblk = self.Hb * self.Wb
        per = 2 * M + (self.K + 7) // 8
        raw = np.frombuffer(_shake(pn_bytes, b"chips", self.page_index, nblk * per),
                            dtype=np.uint8).reshape(nblk, per)[self._blk_ids]
        keys = raw[:, :2 * M].reshape(-1, M, 2).astype(np.uint16)
        keys = (keys[..., 0] << 8) | keys[..., 1]
        perm = np.argsort(keys, axis=1, kind="stable")[:, :2 * self.K]
        fa = BAND_IDX[perm[:, 0::2]]
        fc = BAND_IDX[perm[:, 1::2]]
        sbits = np.unpackbits(raw[:, 2 * M:], axis=1)[:, :self.K]
        signs = np.where(sbits == 1, 1.0, -1.0)
        return fa, fc, signs

    def amplitudes(self, fa, fc, alpha: float = ALPHA) -> np.ndarray:
        """Per-chip pair-difference amplitude: min(alpha, HOST_FRAC*|host diff|).
        The mark never exceeds HOST_FRAC of the clean host difference, so it
        can never flip that difference's sign: reading sign(pair difference)
        off a single marked copy returns the HOST's sign, independent of the
        pattern. Chips whose host difference is ~0 (e.g. blocks holding only
        a horizontal rule) carry nothing - there the mark would sit alone."""
        rr = np.arange(self.nb)[:, None]
        ha, hc = self._host[rr, fa], self._host[rr, fc]
        amp = np.minimum(alpha, HOST_FRAC * np.abs(ha - hc))
        if COEF_FRAC > 0:
            amp = np.minimum(amp, 2.0 * COEF_FRAC * np.minimum(np.abs(ha), np.abs(hc)))
        return amp

    def pattern(self, pn_bytes: bytes, alpha: float = ALPHA) -> np.ndarray:
        """Pixel-domain mark for this PN (already gain-shaped)."""
        fa, fc, s = self.chips(pn_bytes)
        amp = self.amplitudes(fa, fc, alpha)
        P = np.zeros((self.nb, 64))
        rr = np.arange(self.nb)[:, None]
        np.add.at(P, (rr, fa), s * amp / 2.0)
        np.add.at(P, (rr, fc), -s * amp / 2.0)
        blocks = np.einsum('ji,njl,lm->nim', M8, P.reshape(-1, 8, 8), M8)  # IDCT
        full = np.zeros((self.Hb, 8, self.Wb, 8))
        full[self.brows, :, self.bcols, :] = blocks * self._gsel
        return full.reshape(self.shape)

    def diffs(self, gray: np.ndarray, pn_bytes: bytes = None) -> np.ndarray:
        """Raw keyed pair differences of `gray` for this PN's chips (length n).
        Without a PN an all-zero key is used (layout only; not a detector)."""
        fa, fc, _ = self.chips(pn_bytes if pn_bytes is not None else bytes(32))
        D = _dct_sel(gray, self.brows, self.bcols).reshape(self.nb, 64)
        rr = np.arange(self.nb)[:, None]
        return (D[rr, fa] - D[rr, fc]).reshape(-1)

    def embed(self, page: np.ndarray, pn_bytes: bytes, alpha: float = ALPHA,
              mode: str = "additive") -> np.ndarray:
        if mode != "additive":
            raise ValueError("TS-WM2 supports additive embedding only")
        return np.clip(np.asarray(page, dtype=np.float64) + self.pattern(pn_bytes, alpha), 0, 255)


def psnr(a, b) -> float:
    mse = np.mean((np.asarray(a, np.float64) - np.asarray(b, np.float64)) ** 2)
    return 10 * np.log10(255 ** 2 / max(mse, 1e-9))


OPS_ALPHA = ALPHA
OPS_MODE = "additive"
DENSITY_CELLS_THRESHOLD = 3000  # kept for callers; no longer changes alpha


def select_alpha_for_cells(cells_per_page: float) -> tuple:
    """Operating point. TS-WM2 uses ONE amplitude for every page: informed
    detection removes the host term, so sparse pages no longer need a larger
    alpha, and a density-dependent alpha only made z depend on the document.
    Returns (alpha, reason)."""
    return ALPHA, (f"{SCHEME}: fixed α={ALPHA:g} ({cells_per_page:.0f} textured blocks/page; "
                   f"informed detection, no density switch)")


def mark_pdf(pdf_bytes: bytes, pn_bytes: bytes, page_no=None, dpi: int = 150,
             alpha: float = None, mode: str = "additive"):
    """Render page(s) -> embed -> rebuild PDF with watermarked raster pages.

    page_no=None marks ALL pages (each page gets its own keystream, so
    per-page evidence is independent and pools across pages).
    alpha=None uses select_alpha_for_cells (fixed ALPHA); an explicit alpha
    overrides (sweeps/benchmarks).

    Each marked page is sized so the raster re-renders at EXACTLY the embedded
    pixel grid (page_pts = px/dpi*72); a fractional re-render scale destroys
    the mid-frequency pairs. Returns (pdf_bytes, stats)."""
    src = fitz.open(stream=pdf_bytes, filetype="pdf")
    pages = list(range(len(src))) if page_no is None else [page_no]
    auto_reason = None
    out = fitz.open()
    stats_pages = []
    for i in range(len(src)):
        if i in pages:
            page = render_page_gray(pdf_bytes, i, dpi)
            geo = PageGeometry(page, i)
            if alpha is None:
                alpha, auto_reason = select_alpha_for_cells(geo.nb)
            wm = np.round(geo.embed(page, pn_bytes, alpha, mode))
            buf = io.BytesIO()
            PILImage.fromarray(wm.astype(np.uint8)).save(buf, "PNG", optimize=True)
            pt_w, pt_h = page.shape[1] * 72.0 / dpi, page.shape[0] * 72.0 / dpi
            p = out.new_page(width=pt_w, height=pt_h)
            p.insert_image(fitz.Rect(0, 0, pt_w, pt_h), stream=buf.getvalue(),
                           keep_proportion=False)
            stats_pages.append({"page": i, "psnr_db": round(float(psnr(page, wm)), 1),
                                "cells": int(geo.n), "blocks": int(geo.nb)})
        else:
            out.insert_pdf(src, from_page=i, to_page=i)
    res = {"psnr_db": min(s["psnr_db"] for s in stats_pages),
           "cells": sum(s["cells"] for s in stats_pages), "alpha": alpha, "mode": mode,
           "scheme": SCHEME, "dpi": dpi, "pages_marked": [s["page"] for s in stats_pages],
           "per_page": stats_pages}
    if auto_reason:
        res["alpha_select"] = auto_reason
    return out.tobytes(), res


class Tracer:
    """Multi-page informed tracer (see module docstring).

    Per page: align the leak to the reference (content-based, +-search px,
    same alignment for every candidate), form the residual leak - reference,
    weight each block by the inverse of its residual band energy (a crop's
    missing area, a blurred block or heavy JPEG noise is down-weighted, not
    trusted), and project onto the gain-shaped DCT basis once. Each candidate
    then costs one keystream expansion and one gather per page. Pages pool:
    z = sum_p num_p / sqrt(sum_p den_p)."""

    NOISE_FLOOR = 0.25   # added to every block's noise estimate (DCT units^2)

    def __init__(self, ref_pages, search: int = 2, page_indices=None):
        """page_indices: the document page number of each ref page, when only
        some pages are scored (a leak that shows pages 3 and 5 of 21)."""
        self.refs = [np.asarray(p, dtype=np.float64) for p in ref_pages]
        self.page_indices = list(page_indices) if page_indices is not None else list(range(len(self.refs)))
        self.geos = [PageGeometry(p, i) for p, i in zip(self.refs, self.page_indices)]
        self.search = search
        self.shifts = [(dy, dx) for dy in range(-search, search + 1)
                       for dx in range(-search, search + 1)]

    def _align(self, ref, leak):
        best, best_err = (0, 0), None
        for dy, dx in self.shifts:
            e = float(np.mean((np.roll(np.roll(leak, dy, axis=0), dx, axis=1) - ref) ** 2))
            if best_err is None or e < best_err:
                best, best_err = (dy, dx), e
        dy, dx = best
        return np.roll(np.roll(leak, dy, axis=0), dx, axis=1), best

    def _prepare(self, pidx, leak):
        geo, ref = self.geos[pidx], self.refs[pidx]
        leak = np.asarray(leak, dtype=np.float64)
        if leak.shape != ref.shape:
            raise ValueError(f"leak page {pidx} shape {leak.shape} != reference {ref.shape}")
        aligned, shift = self._align(ref, leak)
        resid = (aligned - ref) * geo.gain
        Y = _dct_sel(resid, geo.brows, geo.bcols).reshape(geo.nb, 64)
        noise = np.mean(Y[:, BAND_IDX] ** 2, axis=1) + self.NOISE_FLOOR
        return {"Y": Y / noise[:, None], "shift": shift}

    def _score(self, pidx, prep, pn_bytes):
        geo = self.geos[pidx]
        fa, fc, s = geo.chips(pn_bytes)
        rr = np.arange(geo.nb)[:, None]
        c = (prep["Y"][rr, fa] - prep["Y"][rr, fc]) * geo.amplitudes(fa, fc)
        return float((s * c).sum()), float((c * c).sum())

    def _z(self, preps, pn_bytes):
        parts = [self._score(p, prep, pn_bytes) for p, prep in enumerate(preps)]
        num = sum(a for a, _ in parts)
        den = sum(b for _, b in parts)
        per_page = [a / np.sqrt(b) if b > 0 else 0.0 for a, b in parts]
        return (num / np.sqrt(den) if den > 0 else 0.0), per_page

    def prepare(self, leak_pages):
        return [self._prepare(p, lp) for p, lp in enumerate(leak_pages)]

    def score(self, leak_pages, pn_bytes: bytes) -> float:
        return self._z(self.prepare(leak_pages), pn_bytes)[0]

    def heatmap(self, leak_page, pn_bytes: bytes, page_index: int = 0) -> np.ndarray:
        """Per-block evidence map (Hb x Wb) for one candidate on one page:
        the block's share of the numerator. Positive = agrees with the PN."""
        geo = self.geos[page_index]
        prep = self._prepare(page_index, leak_page)
        fa, fc, s = geo.chips(pn_bytes)
        rr = np.arange(geo.nb)[:, None]
        c = (prep["Y"][rr, fa] - prep["Y"][rr, fc]) * geo.amplitudes(fa, fc)
        heat = np.zeros((geo.Hb, geo.Wb))
        heat[geo.brows, geo.bcols] = (s * c).sum(axis=1)
        return heat

    def trace(self, leak_pages, candidates: dict, n_null: int = 64) -> dict:
        """leak_pages: list of arrays aligned with ref_pages.
        candidates: {recipient_id: [(session_id_hex, pn_bytes), ...]}.
        Returns ranked results + verdict at T = 6 sigma with a 2 sigma margin
        over the runner-up. Never accuses on a weak match."""
        P = len(self.geos)
        preps = self.prepare(leak_pages)
        # Out-of-sample null (reported only; the decision uses the analytic
        # N(0,1)/Hoeffding null). Deterministic, key-independent patterns.
        null_z = [self._z(preps, hashlib.sha256(b"TraceSeal/null/" + i.to_bytes(4, "big")).digest())[0]
                  for i in range(n_null)]
        results = []
        for rid, sessions in candidates.items():
            for sid_hex, pn in sessions:
                z, zs = self._z(preps, pn)
                results.append({"recipient": rid, "session": sid_hex[:8], "z": round(float(z), 2),
                                "per_page_z": [round(float(x), 2) for x in zs]})
        results.sort(key=lambda r: -r["z"])
        top = results[0] if results else None
        second = float(results[1]["z"]) if len(results) > 1 else 0.0
        attributed = bool(top and top["z"] >= T_SIGMA and top["z"] - second >= 2.0)
        return {
            "verdict": "ATTRIBUTED" if attributed else "UNATTRIBUTED",
            "threshold": T_SIGMA,
            "best": top,
            "runner_up_z": round(second, 2),
            "null_max_abs_z": round(float(max(abs(z) for z in null_z)) if null_z else 0.0, 2),
            "null_mean": round(float(np.mean(null_z)) if null_z else 0.0, 3),
            "null_sd": round(float(np.std(null_z)) if null_z else 0.0, 3),
            "ranking": results[:8],
            "null_trials": n_null,
            "null_model": "analytic Rademacher: z~N(0,1), P(z>=t)<=exp(-t^2/2)",
            "search_px": self.search,
            "shifts_searched": len(self.shifts),
            "alignment": [list(p["shift"]) for p in preps],
            "pages": P,
            "page_numbers": [i + 1 for i in self.page_indices],
            "scheme": SCHEME,
        }
