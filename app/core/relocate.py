"""Screenshot relocation: put a leaked IMAGE back on the reference page grid.

A PDF leak renders straight onto the 150-dpi reference grid. An image leak
(a page saved from the reader, a screen capture, a capture forwarded as JPEG)
arrives at its own size: the page sits somewhere inside it, possibly only
partly visible, next to other screen content, at the display's scale.

  1. coarse: masked normalized cross-correlation (Padfield, 2010), computed
     with FFTs, of every reference page against the leak over a geometric
     grid of display scales. Masked NCC scores only the overlap, so a page
     that is half off-screen, or surrounded by the app's frame, still peaks.
  2. fine: small text patches of the reference are re-located in the leak at
     full resolution (sub-pixel peak), and a per-axis scale + offset is fitted
     by least squares with outlier rejection. Run twice.
  3. resample the leak onto the reference grid. Pixels the capture does not
     cover are filled with the clean reference itself: zero residual, so they
     add no evidence for or against any candidate (the tracer's z is computed
     only over what was actually captured).

Only geometry is estimated here; the watermark decision is unchanged (the
tracer's T = 6 sigma test). A capture shrunk well below the reader's 1:1
display loses the mark physically (measured: x0.83 z~7-9, x0.65 z~3), and no
relocation can bring it back.
"""
import numpy as np
import PIL.Image as PILImage

# Display scale = captured px per reference px. Below ~0.75 the mark is gone
# (measured), so the search starts at 0.7; 1.0 (the reader's own 1:1 display)
# is always on the grid.
SCALES = np.union1d(np.geomspace(0.7, 2.6, 23), [1.0])     # ~6% steps
DS_MIN, DS_MAX = 4, 16     # rough working scale (reference px per rough px), by leak size
CANDIDATES = 10             # distinct rough placements carried to the fine stage
NATIVE = 4                  # plus the best pages at the reader's own 1:1 scale
TIE = 0.01                  # pages whose agreement is this close are indistinguishable
MIN_OVERLAP = 0.10          # of the page area (or half the leak, if smaller) for a candidate
MIN_COARSE_NCC = 0.35
MIN_FINE_NCC = 0.80         # full-resolution agreement of the placed capture
PATCH = 64                  # fine-stage patch (reference px)
VAR_TEXTURE = 1.0           # rough stage: an overlap with less texture than this carries no geometry


def _resize(a, w, h, flt=PILImage.BILINEAR):
    return np.asarray(PILImage.fromarray(np.asarray(a, dtype=np.float32)).resize(
        (max(1, int(w)), max(1, int(h))), flt), dtype=np.float64)


def _box_blur(a, r):
    """Mean over a (2r+1)^2 window (edge-clamped), via integral images."""
    p = np.pad(a, r + 1, mode="edge")
    c = p.cumsum(0).cumsum(1)
    k = 2 * r + 1
    s = c[k:, k:] - c[:-k, k:] - c[k:, :-k] + c[:-k, :-k]
    return s[:a.shape[0], :a.shape[1]] / (k * k)


def _texture(a):
    """High-pass: the image minus its local mean. At the rough scale, raw
    brightness is dominated by large shapes (a dark title bar, a white page,
    a grey tray) that can out-correlate the true placement; text texture
    cannot be matched by a wrong page or scale."""
    return a - _box_blur(a, 3)


def _tside(T, sh):
    fft = np.fft.rfft2
    Tr = np.zeros(sh); Tr[:T.shape[0], :T.shape[1]] = T[::-1, ::-1]
    T2 = np.zeros(sh); T2[:T.shape[0], :T.shape[1]] = (T ** 2)[::-1, ::-1]
    Mr = np.zeros(sh); Mr[:T.shape[0], :T.shape[1]] = 1.0
    return fft(Tr), fft(T2), fft(Mr)


def _fside(F, sh):
    fft = np.fft.rfft2
    Fp = np.zeros(sh); Fp[:F.shape[0], :F.shape[1]] = F
    F2 = np.zeros(sh); F2[:F.shape[0], :F.shape[1]] = F ** 2
    Mf = np.zeros(sh); Mf[:F.shape[0], :F.shape[1]] = 1.0
    return fft(Fp), fft(F2), fft(Mf)


def _ncc_map(ts, fs, sh, min_n, var_min=25.0):
    ifft = np.fft.irfft2
    (Ft, Ft2, Fm), (Ff, Ff2, Fmf) = ts, fs
    n = np.rint(ifft(Fm * Fmf, sh))
    sT = ifft(Ft * Fmf, sh)
    sF = ifft(Fm * Ff, sh)
    sT2 = ifft(Ft2 * Fmf, sh)
    sF2 = ifft(Fm * Ff2, sh)
    sTF = ifft(Ft * Ff, sh)
    nn = np.maximum(n, 1.0)
    num = sTF - sT * sF / nn
    vT = np.maximum(sT2 - sT ** 2 / nn, 0.0)
    vF = np.maximum(sF2 - sF ** 2 / nn, 0.0)
    # flat overlaps (page margin against a flat app frame) carry no geometry
    ok = (n >= min_n) & (vT > var_min * nn) & (vF > var_min * nn)
    out = np.full(sh, -1.0)
    out[ok] = num[ok] / np.sqrt(vT[ok] * vF[ok])
    return out, n


def _masked_ncc(T, F, min_n, var_min=25.0):
    """NCC of template T at every placement over image F, scored on the
    overlap only (FFT form). Index [py, px] means T's top-left sits at
    (py - hT + 1, px - wT + 1) in F. Returns (score map, overlap count)."""
    sh = (T.shape[0] + F.shape[0] - 1, T.shape[1] + F.shape[1] - 1)
    return _ncc_map(_tside(T, sh), _fside(F, sh), sh, min_n, var_min)


def _scan(leak, refs):
    """Rough placement of every page at every scale:
    [(significance, page, scale, ty, tx, ncc)] with
    leak(s*y + ty, s*x + tx) ~ ref(y, x)."""
    # a full screenshot is searched coarsely; a small crop needs finer steps
    # to keep enough text to correlate (a 3% crop is ~260x170 px)
    DS = int(np.clip(min(leak.shape) // 70, DS_MIN, DS_MAX))
    smalls = [_texture(_resize(r, r.shape[1] / DS, r.shape[0] / DS, PILImage.BOX)) for r in refs]
    hT = max(t.shape[0] for t in smalls)
    wT = max(t.shape[1] for t in smalls)
    Hl, Wl = leak.shape
    tcache, found = {}, []
    for s in SCALES:
        w, h = Wl / (s * DS), Hl / (s * DS)
        if w < 8 or h < 8 or w > 1200 or h > 1200:
            continue
        F = _texture(_resize(leak, w, h, PILImage.BOX))
        fx, fy = Wl / F.shape[1], Hl / F.shape[0]     # leak px per rough px
        # padded sizes rounded up to 32 so page-side FFTs are reused
        sh = (-(-(hT + F.shape[0]) // 32) * 32, -(-(wT + F.shape[1]) // 32) * 32)
        fs = _fside(F, sh)
        for k, T in enumerate(smalls):
            if (k, sh) not in tcache:
                tcache[(k, sh)] = _tside(T, sh)
            sc, n = _ncc_map(tcache[(k, sh)], fs, sh, min(MIN_OVERLAP * T.size, 0.5 * F.size), VAR_TEXTURE)
            # rank by significance, not raw NCC: a thin sliver of overlap can
            # out-correlate the true placement at this blur (measured 0.844 vs
            # 0.816) but carries far less evidence. Fisher z times sqrt(n).
            sig = np.arctanh(np.clip(sc, -0.999, 0.999)) * np.sqrt(n)
            i = int(np.argmax(sig))
            py, px = divmod(i, sc.shape[1])
            found.append((float(sig.flat[i]), k, float(s),
                          (py - T.shape[0] + 1) * fy, (px - T.shape[1] + 1) * fx,
                          float(sc.flat[i])))
    return found


def _candidates(found):
    """The strongest rough placements, plus the best placements at the
    reader's own 1:1 scale (the common case). Slots are counted per distinct
    placement, not per page: pages that look alike (a shared letterhead)
    peak at the same spot and would otherwise crowd out the true placement."""
    found = [f for f in found if f[5] >= MIN_COARSE_NCC]
    groups = {}
    for f in found:
        groups.setdefault((f[2], round(f[3] / 16), round(f[4] / 16)), []).append(f)
    ranked = sorted(groups.values(), key=lambda fs: -max(x[0] for x in fs))
    native = [fs for fs in ranked[CANDIDATES:] if fs[0][2] == 1.0][:NATIVE]
    out = []
    for fs in ranked[:CANDIDATES] + native:
        out.extend(sorted(fs, reverse=True))
    return out


def _agreement(leak, ref, S, T):
    """Pearson correlation of the placed capture with the page, over the
    covered text area: how well this page and geometry explain the capture."""
    out, m = _warp(leak, ref.shape, S, T, PILImage.BILINEAR)
    sel = m & (ref < 250)
    if sel.sum() < 2000:
        return -1.0
    a, b = out[sel] - out[sel].mean(), ref[sel] - ref[sel].mean()
    return float((a * b).sum() / (np.sqrt((a * a).sum() * (b * b).sum()) or 1.0))


def _subpix(sc, i, j):
    def p(a, b, c):
        d = a - 2 * b + c
        return 0.0 if d >= 0 else 0.5 * (a - c) / d
    dy = p(sc[i - 1, j], sc[i, j], sc[i + 1, j]) if 0 < i < sc.shape[0] - 1 else 0.0
    dx = p(sc[i, j - 1], sc[i, j], sc[i, j + 1]) if 0 < j < sc.shape[1] - 1 else 0.0
    return i + dy, j + dx


def _warp(leak, ref_shape, S, T, flt=PILImage.BICUBIC):
    """Sample the leak on the reference grid: ref (x, y) <- leak(Sx x + Tx, Sy y + Ty).
    Returns (image, coverage mask)."""
    H, W = ref_shape
    (sy, sx), (ty, tx) = S, T
    # PIL maps output pixel centres: u = a*(x + .5) + c, sampled at u - .5;
    # we want pixel-centre coordinates u - .5 = sx*x + tx
    c_x = tx - 0.5 * sx + 0.5
    c_y = ty - 0.5 * sy + 0.5
    img = PILImage.fromarray(leak.astype("float32"))
    out = np.asarray(img.transform((W, H), PILImage.AFFINE, (sx, 0, c_x, 0, sy, c_y),
                                   resample=flt), dtype=np.float64)
    ones = PILImage.fromarray(np.ones(leak.shape, dtype="float32"))
    m = np.asarray(ones.transform((W, H), PILImage.AFFINE, (sx, 0, c_x, 0, sy, c_y),
                                  resample=PILImage.NEAREST), dtype=np.float64) > 0.5
    return out, m


def _refine(leak, ref, S, T, R, grid=(12, 8)):
    """Re-locate reference text patches in the warped leak; fit a per-axis
    correction. Returns the updated (S, T) and the inlier count."""
    H, W = ref.shape
    warped, m = _warp(leak, ref.shape, S, T, PILImage.BILINEAR)
    pts = []
    # patches are placed over the part of the page the leak covers, so a
    # small crop gets as many as a full page
    rows, cols = np.nonzero(m.any(axis=1))[0], np.nonzero(m.any(axis=0))[0]
    if not len(rows) or not len(cols):
        return S, T, 0
    # the search window cannot be wider than the crop leaves room for
    R = int(min(R, max(3, (min(rows[-1] - rows[0], cols[-1] - cols[0]) - PATCH) // 3)))
    y_lo, y_hi = max(PATCH // 4, rows[0] + R), min(H - PATCH - PATCH // 4, rows[-1] - R - PATCH)
    x_lo, x_hi = max(PATCH // 4, cols[0] + R), min(W - PATCH - PATCH // 4, cols[-1] - R - PATCH)
    if y_hi < y_lo or x_hi < x_lo:
        return S, T, 0
    for cy in np.linspace(y_lo, y_hi, grid[0]):
        for cx in np.linspace(x_lo, x_hi, grid[1]):
            y0, x0 = int(cy), int(cx)
            P = ref[y0:y0 + PATCH, x0:x0 + PATCH]
            if P.std() < 12:
                continue
            ya, xa = max(0, y0 - R), max(0, x0 - R)
            Wn = warped[ya:y0 + PATCH + R, xa:x0 + PATCH + R]
            if m[ya:y0 + PATCH + R, xa:x0 + PATCH + R].mean() < 0.999 or Wn.std() < 12:
                continue
            sc, n = _masked_ncc(P, Wn, P.size)
            full = n >= P.size          # only placements fully inside the window
            sc = np.where(full, sc, -1.0)
            i = int(np.argmax(sc))
            if sc.flat[i] < 0.6:
                continue
            py, px = _subpix(sc, *divmod(i, sc.shape[1]))
            dy = (py - PATCH + 1 + ya) - y0
            dx = (px - PATCH + 1 + xa) - x0
            pts.append((y0 + PATCH / 2, x0 + PATCH / 2, dy, dx))
    if len(pts) < 3:
        return S, T, len(pts)
    a = np.array(pts)
    keep = np.ones(len(a), bool)
    for _ in range(3):
        fits = []
        for col, d in ((0, 2), (1, 3)):
            A = np.stack([a[keep, col], np.ones(keep.sum())], 1)
            coef, *_ = np.linalg.lstsq(A, a[keep, d], rcond=None)
            fits.append(coef)
        res = np.hypot(a[:, 2] - (fits[0][0] * a[:, 0] + fits[0][1]),
                       a[:, 3] - (fits[1][0] * a[:, 1] + fits[1][1]))
        new = res <= max(1.0, 3 * np.median(res[keep]))
        if new.sum() < 3 or (new == keep).all():
            break
        keep = new
    # warped(x) = leak(S x + T) and the patch at ref x shows up at x + d(x),
    # d(x) = u x + v  =>  ref x ~ leak(S (x + u x + v) + T)
    (uy, vy), (ux, vx) = fits
    (sy, sx), (ty, tx) = S, T
    return (sy * (1 + uy), sx * (1 + ux)), (ty + sy * vy, tx + sx * vx), int(keep.sum())


def _place(leak, ref, S, T):
    """The capture on the reference grid; uncovered pixels take the clean
    reference (zero residual: no evidence either way)."""
    # a 1:1 capture is copied pixel for pixel: no interpolation blur
    if abs(S[0] - 1) < 0.002 and abs(S[1] - 1) < 0.002:
        S, T = (1.0, 1.0), (round(T[0]), round(T[1]))
        out, m = _warp(leak, ref.shape, S, T, PILImage.NEAREST)
    else:
        out, m = _warp(leak, ref.shape, S, T)
    # drop a 2 px rim at the capture edge (resampling reaches outside it)
    from PIL import ImageFilter
    m = np.asarray(PILImage.fromarray((m * 255).astype("uint8")).filter(
        ImageFilter.MinFilter(5)), dtype=np.float64) > 127
    return np.where(m, out, ref), S, T, float(m.mean())


def relocate(leak, refs):
    """Leak image (2-D gray array) -> ({page index: page on the reference
    grid}, geometry report), or None when no page of this document is
    confidently found in it.

    Usually one page is returned. When several pages explain the capture
    equally well (identical letterhead, the footer off-screen), the capture
    is placed on each of them: the tracer pools pages into one statistic, so
    the true page still carries the evidence and nothing is tested twice."""
    leak = np.asarray(leak, dtype=np.float64)
    fits, settled = [], set()
    for _, k, sc, ty, tx, _ in _candidates(_scan(leak, refs)):
        if k in settled:          # this page already has a near-exact fit
            continue
        S, T, inl = (sc, sc), (ty, tx), 0
        # a sparse first pass rejects a false rough match cheaply
        for R, grid in ((64, (7, 5)), (16, (12, 8)), (4, (12, 8)), (2, (12, 8))):
            S, T, inl = _refine(leak, refs[k], S, T, R, grid)
            if inl < 3:
                break
        if inl < 3:
            continue
        agree = _agreement(leak, refs[k], S, T)
        if agree >= MIN_FINE_NCC:
            fits.append((agree, k, S, T, inl))
            if agree >= 0.97:
                settled.add(k)
    if not fits:
        return None
    best_agree = max(f[0] for f in fits)
    per_page = {}
    for f in sorted(fits, reverse=True):
        if f[0] >= best_agree - TIE and f[1] not in per_page:
            per_page[f[1]] = f
    placed, report = {}, []
    for k, (agree, _, S, T, inl) in sorted(per_page.items()):
        placed[k], S, T, cov = _place(leak, refs[k], S, T)
        report.append({"page": k, "scale": [round(float(S[0]), 4), round(float(S[1]), 4)],
                       "offset": [round(float(T[0]), 1), round(float(T[1]), 1)],
                       "coverage": round(cov, 3), "patches": inl,
                       "agreement": round(agree, 3)})
    return placed, {"pages": [r["page"] for r in report], "placements": report}
