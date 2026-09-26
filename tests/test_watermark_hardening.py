"""Watermark hardening: single-copy removal, JPEG margin, false positives.

Everything here is deterministic (fixed PNs, fixed JPEG settings), so the
floors below are measured numbers minus a safety margin, not coin flips.
Measured with TS-WM2 at alpha=48 (wm-scratch/spread.py, 20 sessions):
demo brief JPEG q30 z min 27.1 / median 28.3; dense page min 9.7 / median 12.4;
wrong-PN max |z| 3.5 over 2 x 1000 trials; PSNR >= 50.5 dB.
"""
import hashlib
import io
import os
import sys

import numpy as np
import PIL.Image as PILImage
import PIL.ImageFilter as PILImageFilter
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.core import watermark as wm  # noqa: E402


# ----------------------------------------------------------------- fixtures
def _pn(i: int, tag: bytes = b"sess") -> bytes:
    return hashlib.sha256(tag + i.to_bytes(4, "big")).digest()


def _dense_pdf() -> bytes:
    """A dense text page: justified 8.5pt body, a Courier table with rules,
    and a grey banner - denser than the demo brief."""
    import fitz
    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((50, 60), "ANNEX D — LOGISTICS AND REPLENISHMENT", fontsize=14,
                     fontname="Helvetica-Bold")
    body = ("The task group shall maintain readiness state C-2 and report contacts "
            "within the northern corridor, course and speed, to the duty officer. "
            "Logistics annex D covers fuel, stores and ammunition replenishment at sea. ") * 30
    page.insert_textbox(fitz.Rect(50, 80, 545, 560), body, fontsize=8.5, fontname="Helvetica")
    y = 580
    for r in range(10):
        for c in range(5):
            page.insert_text((55 + c * 98, y), f"R{r}C{c} {r * 37 + c * 11:05d}",
                             fontsize=8, fontname="Courier")
        page.draw_line(fitz.Point(50, y + 4), fitz.Point(545, y + 4), width=0.4)
        y += 18
    page.draw_rect(fitz.Rect(50, 770, 545, 810), color=(0, 0, 0), fill=(0.85, 0.85, 0.85))
    page.insert_text((60, 795), "RESTRICTED — handle per distribution list", fontsize=10,
                     fontname="Helvetica-Bold")
    return doc.tobytes()


@pytest.fixture(scope="module")
def demo_doc():
    sys.path.insert(0, os.path.join(ROOT, "demo"))
    from run_demo import fitz_make_pdf
    return _doc(fitz_make_pdf())


@pytest.fixture(scope="module")
def dense_doc():
    return _doc(_dense_pdf())


def _pages(pdf_bytes):
    import fitz
    n = len(fitz.open(stream=pdf_bytes, filetype="pdf"))
    return [wm.render_page_gray(pdf_bytes, i, 150) for i in range(n)]


def _doc(pdf_bytes):
    return {"pdf": pdf_bytes, "refs": _pages(pdf_bytes)}


def _marked(doc, pn):
    out, stats = wm.mark_pdf(doc["pdf"], pn)
    return _pages(out), stats


def _jpeg(a, q):
    buf = io.BytesIO()
    PILImage.fromarray(np.clip(a, 0, 255).astype("uint8")).save(buf, "JPEG", quality=q)
    return np.asarray(PILImage.open(buf).convert("L"), dtype=np.float64)


def _true_z(t, rid="B"):
    return [r["z"] for r in t["ranking"] if r["recipient"] == rid][0]


# ----------------------------------------------- key-free DCT helpers (attacker)
def _M8():
    n = np.arange(8)
    M = np.sqrt(2.0 / 8) * np.cos(np.pi * (2 * n + 1) * n.reshape(8, 1) / 16)
    M[0, :] = np.sqrt(1.0 / 8)
    return M


_A = _M8()
_V1_PAIRS = [(2, 3), (3, 2), (3, 3), (1, 4), (4, 1), (2, 4), (4, 2), (3, 4), (4, 3), (4, 4)]


def _dct(g):
    H, W = g.shape
    b = g.reshape(H // 8, 8, W // 8, 8)
    return np.einsum('ij,bjkl,lm->bikm', _A, b, _A).transpose(0, 2, 1, 3)


def _idct(D):
    rec = np.einsum('ij,bjkl,lm->bikm', _A.T, D.transpose(0, 2, 1, 3), _A.T)
    return rec.reshape(rec.shape[0] * 8, rec.shape[2] * 8)


def _v1_cells(page):
    H, W = page.shape
    mask = page.reshape(H // 8, 8, W // 8, 8).var(axis=(1, 3)) > 25.0
    rows, cols = np.where(mask)
    f1 = np.array([_V1_PAIRS[i % 10] for i in range(len(rows))])
    f2 = f1[:, ::-1]
    D = _dct(page)
    v = D[rows, cols, f1[:, 0], f1[:, 1]] - D[rows, cols, f2[:, 0], f2[:, 1]]
    return D, rows, cols, f1, f2, v


def single_copy_vote_attack(pages, strength=2.0, lam=1.0, period=256, chunk=256):
    """The reviewer's single-copy removal attack, hardened for real pages.

    Uses ONLY the marked copy - no key, no reference page. Public v1 geometry:
    textured-block mask computed from the marked copy, cycled mid-frequency
    pair per cell, the 256-bit pattern tiled across every page.
      1. per cell, a large |pair difference| (>= tau) was pushed to +-2a in the
         pattern's direction -> vote sign(v); a small one was pushed to ~0
         against it and keeps the host's opposite sign -> vote -lam*sign(v);
      2. majority-vote every pattern bit across all repeats on all pages; tau
         and the page start offset are self-tuned for vote consistency, and a
         per-chunk +-2 re-sync absorbs mask mismatches;
      3. subtract strength*2*alpha_hat*bit from every large cell.
    On the v1 scheme this takes the demo brief's true session from z~18 to
    z~2 (UNATTRIBUTED) and the dense page from z~8 to z~-1."""
    cells = [_v1_cells(p) for p in pages]
    allv = np.concatenate([c[5] for c in cells])
    big = np.abs(allv)[np.abs(allv) > 2.0]
    alpha_hat = float(np.median(big)) / 2.0 if big.size else 10.0

    def run(tau, start):
        votes = np.zeros(period)
        offsets = []
        for (_, _, _, _, _, v) in cells:
            cv = np.where(np.abs(v) >= tau, np.sign(v), -lam * np.sign(v))
            off, offs = start, np.zeros(len(v), dtype=int)
            for st in range(0, len(v), chunk):
                idx = np.arange(st, min(len(v), st + chunk))
                if np.abs(votes).sum() > 0:
                    scores = {o: float((cv[idx] * np.sign(votes[(idx + o) % period])).sum())
                              for o in range(off - 2, off + 3)}
                    off = max(scores, key=scores.get)
                offs[idx] = off
                np.add.at(votes, (idx + off) % period, cv[idx])
            offsets.append(offs)
        return votes, offsets

    best = None
    for tf in (0.75, 1.0, 1.25, 1.5, 1.75):
        for start in range(-4, 5):
            votes, offs = run(tf * alpha_hat, start)
            sc = float(np.abs(votes).sum())
            if best is None or sc > best[0]:
                best = (sc, votes, offs, tf * alpha_hat)
    _, votes, offsets, tau = best
    bits = np.where(votes >= 0, 1.0, -1.0)
    out = []
    for (D, rows, cols, f1, f2, v), offs in zip(cells, offsets):
        b = bits[(np.arange(len(v)) + offs) % period]
        need = np.where(np.abs(v) >= tau, strength * 2 * alpha_hat * b, 0.0) / 2.0
        D = D.copy()
        D[rows, cols, f1[:, 0], f1[:, 1]] -= need
        D[rows, cols, f2[:, 0], f2[:, 1]] += need
        out.append(np.clip(np.round(_idct(D)), 0, 255))
    return out


def positions_known_attack(pages, pn, alpha, strength=1.0, predictor="raw"):
    """WORST CASE for TS-WM2: the attacker is GIVEN the keyed pair positions
    of every chip (the selection half of the key) but not the signs. Estimate
    every sign from the single marked copy (raw pair difference, or after a
    median-filter host prediction), then subtract the estimated gain-shaped
    mark. Returns (attacked_pages, sign_agreement)."""
    out, agree = [], []
    for i, page in enumerate(pages):
        geo = wm.PageGeometry(page, i)            # attacker geometry from the marked copy
        fa, fc, s_true = geo.chips(pn)
        rr = np.arange(geo.nb)[:, None]
        D = wm._dct_sel(page, geo.brows, geo.bcols).reshape(geo.nb, 64)
        v = D[rr, fa] - D[rr, fc]
        if predictor == "median":
            den = np.asarray(PILImage.fromarray(page.astype("uint8")).filter(
                PILImageFilter.MedianFilter(3)), dtype=np.float64)
            Dd = wm._dct_sel(den, geo.brows, geo.bcols).reshape(geo.nb, 64)
            v = v - (Dd[rr, fa] - Dd[rr, fc])
        e = np.where(v >= 0, 1.0, -1.0)
        agree.append(float(np.mean(e == s_true)))
        P = np.zeros((geo.nb, 64))
        np.add.at(P, (rr, fa), e * alpha / 2.0)
        np.add.at(P, (rr, fc), -e * alpha / 2.0)
        blocks = np.einsum('ji,njl,lm->nim', _A, P.reshape(-1, 8, 8), _A)
        full = np.zeros((geo.Hb, 8, geo.Wb, 8))
        full[geo.brows, :, geo.bcols, :] = blocks * geo._gsel
        out.append(np.clip(np.round(page - strength * full.reshape(page.shape)), 0, 255))
    return out, float(np.mean(agree))


# --------------------------------------------------------------- 1. removal
@pytest.mark.parametrize("docname", ["demo_doc", "dense_doc"])
def test_single_copy_vote_attack_does_not_remove_mark(docname, request):
    """Reviewer attack (fails on the v1 engine: demo z 18 -> 1.9, dense 8 -> -0.9)."""
    doc = request.getfixturevalue(docname)
    pn = _pn(0)
    marked, _ = _marked(doc, pn)
    cands = {"B": [("aa" * 16, pn)], "A": [("bb" * 16, _pn(0, b"other"))]}
    for strength in (2.0, 1.0):
        cleaned = single_copy_vote_attack(marked, strength=strength)
        t = wm.Tracer(doc["refs"]).trace(cleaned, cands)
        assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B", (strength, t["best"])
        assert _true_z(t) >= 40.0, (strength, _true_z(t))   # measured 68-97


@pytest.mark.parametrize("docname", ["demo_doc", "dense_doc"])
def test_single_copy_sign_estimate_is_chance_even_with_positions(docname, request):
    """Even handed the keyed positions, the per-chip sign read from one copy
    is ~chance (measured 50.5-52.5%): the mark never exceeds 2/3 of the host
    pair difference, so it cannot flip it. Subtracting that estimate (and
    re-compressing) still leaves the true session ATTRIBUTED."""
    doc = request.getfixturevalue(docname)
    pn = _pn(0)
    marked, stats = _marked(doc, pn)
    cands = {"B": [("aa" * 16, pn)], "A": [("bb" * 16, _pn(0, b"other"))]}
    tracer = wm.Tracer(doc["refs"])
    for predictor in ("raw", "median"):
        cleaned, agree = positions_known_attack(marked, pn, stats["alpha"], 1.0, predictor)
        assert agree < 0.55, (predictor, agree)
        for leak in (cleaned, [_jpeg(c, 50) for c in cleaned]):
            t = tracer.trace(leak, cands)
            assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B", (predictor, t["best"])


def test_no_repetition_in_keystream():
    """The PN expansion never tiles (v1 repeated 256 bits across the page)."""
    s = wm.bits_to_signs(_pn(1), 4096)
    assert not np.array_equal(s[:256], s[256:512])
    assert abs(float(s.mean())) < 0.1
    geo = wm.PageGeometry(np.tile(np.array([[0.0, 255.0]]), (64, 32)), 0)
    fa1, fc1, s1 = geo.chips(_pn(1))
    fa2, fc2, s2 = geo.chips(_pn(2))
    assert not (np.array_equal(fa1, fa2) and np.array_equal(s1, s2))


def test_flat_background_untouched(demo_doc):
    """No mark on saturated paper/ink or flat areas (nothing to read or clamp)."""
    marked, stats = _marked(demo_doc, _pn(3))
    ref = demo_doc["refs"][0]
    flat = (ref == 255.0)
    assert np.abs(marked[0] - ref)[flat].max() == 0.0
    assert stats["psnr_db"] >= 40.0


# ---------------------------------------------------------------- 2. margin
JPEG30_FLOOR_DEMO = 20.0    # measured min 27.1 over 20 sessions (median 28.3)
JPEG30_FLOOR_DENSE = 7.0    # measured min 9.7 over 20 sessions (median 12.4)


@pytest.mark.parametrize("docname,floor,n", [("demo_doc", JPEG30_FLOOR_DEMO, 6),
                                             ("dense_doc", JPEG30_FLOOR_DENSE, 3)])
def test_jpeg30_margin_across_sessions(docname, floor, n, request):
    doc = request.getfixturevalue(docname)
    tracer = wm.Tracer(doc["refs"])
    zs = []
    for i in range(n):
        pn = _pn(1000 + i)
        marked, stats = _marked(doc, pn)
        assert stats["psnr_db"] >= 40.0
        leak = [_jpeg(m, 30) for m in marked]
        t = tracer.trace(leak, {"B": [("cc" * 16, pn)],
                                "A": [("dd" * 16, _pn(5000 + i)), ("ee" * 16, _pn(6000 + i))]})
        assert t["verdict"] == "ATTRIBUTED" and t["best"]["recipient"] == "B"
        zs.append(_true_z(t))
    assert min(zs) >= floor, zs


def test_screenshot_and_heavy_shift_unattributed(demo_doc):
    pn = _pn(7)
    marked, _ = _marked(demo_doc, pn)
    cands = {"B": [("aa" * 16, pn)], "A": [("bb" * 16, _pn(8))]}
    tracer = wm.Tracer(demo_doc["refs"])

    def screenshot(a):   # same pipeline as TraceSealSystem.simulate_leak("screenshot")
        img = PILImage.fromarray(a.astype("uint8"))
        small = img.resize((int(img.width * 0.5), int(img.height * 0.5)))
        small = small.filter(PILImageFilter.GaussianBlur(0.8))
        return np.asarray(small.resize(img.size).convert("L"), dtype=np.float64)

    for leak in ([screenshot(m) for m in marked],
                 [np.roll(np.roll(m, 5, axis=0), 7, axis=1) for m in marked]):
        t = tracer.trace(leak, cands)
        assert t["verdict"] == "UNATTRIBUTED" and t["best"]["z"] < 4.0, t["best"]


# ------------------------------------------------------- 3. false positives
def test_false_positives_wrong_sessions_and_unmarked(demo_doc, dense_doc):
    """50 wrong PNs vs a marked JPEG30 leak, and vs unmarked pages: every z
    stays far below T=6 (analytic null: P(z>=6) <= exp(-18) per candidate)."""
    wrong = {"W": [(f"{i:032x}", _pn(9000 + i)) for i in range(50)]}
    marked, _ = _marked(demo_doc, _pn(11))
    for doc, leak in ((demo_doc, [_jpeg(m, 30) for m in marked]),
                      (demo_doc, [_jpeg(r, 30) for r in demo_doc["refs"]]),
                      (dense_doc, [_jpeg(r, 30) for r in dense_doc["refs"]]),
                      (dense_doc, [r.copy() for r in dense_doc["refs"]])):
        t = wm.Tracer(doc["refs"]).trace(leak, wrong)
        assert t["verdict"] == "UNATTRIBUTED"
        assert max(abs(r["z"]) for r in t["ranking"]) < 5.0
        assert t["null_max_abs_z"] < 5.0


def test_null_is_calibrated(demo_doc):
    """Out-of-sample null over 200 wrong PNs on a marked leak ~ N(0, 1)."""
    marked, _ = _marked(demo_doc, _pn(12))
    tracer = wm.Tracer(demo_doc["refs"])
    preps = tracer.prepare([_jpeg(m, 30) for m in marked])
    z = np.array([tracer._z(preps, _pn(20000 + i))[0] for i in range(200)])
    assert abs(z.mean()) < 0.25 and 0.8 < z.std() < 1.2 and np.abs(z).max() < 4.5, \
        (z.mean(), z.std(), np.abs(z).max())


def test_blank_page_does_not_crash():
    import fitz
    doc = fitz.open()
    doc.new_page(width=595, height=842)
    pdf = doc.tobytes()
    out, stats = wm.mark_pdf(pdf, _pn(1))
    refs = _pages(pdf)
    t = wm.Tracer(refs).trace(_pages(out), {"B": [("aa" * 16, _pn(1))]})
    assert t["verdict"] == "UNATTRIBUTED" and stats["cells"] == 0
