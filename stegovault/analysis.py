"""
Steganalysis + quality metrics.

* Chi-square attack   (Westfeld & Pfitzmann, 1999): detects sequential LSB *replacement*.
* RS analysis         (Fridrich, Goljan & Du, 2001): estimates the LSB-replacement embedding rate.
* Sample Pair Analysis(Dumitrescu, Wu & Wang, 2003): independent second estimator of the rate.
* LSB-plane image     : visual check; embedded regions look like noise.
* PSNR / SSIM         : how invisible the change is.

StegoVault embeds with keyed scattering + LSB *matching* (±1), which breaks the
pair-of-values symmetry both attacks rely on. `legacy_embed` reproduces the
original tool's sequential LSB replacement so the difference can be demonstrated.
"""
from __future__ import annotations

import numpy as np
from PIL import Image
from scipy import ndimage
from scipy.stats import chi2 as chi2_dist


def _rgb(img: Image.Image) -> np.ndarray:
    return np.array(img.convert("RGB"), dtype=np.uint8)


# --------------------------------------------------------------------------- chi-square
def _chi_curve(flat: np.ndarray, steps: int) -> list[float]:
    curve = []
    for i in range(1, steps + 1):
        part = flat[: max(256, len(flat) * i // steps)]
        h = np.bincount(part, minlength=256).astype(float)
        even, odd = h[0::2], h[1::2]
        exp = (even + odd) / 2
        mask = exp > 4
        if mask.sum() < 2:
            curve.append(0.0)
            continue
        stat = float((((even - exp) ** 2)[mask] / exp[mask]).sum())
        curve.append(float(1 - chi2_dist.cdf(stat, int(mask.sum()) - 1)))
    return curve


def chi_square_attack(img: Image.Image, steps: int = 20) -> dict:
    """Per-channel embedding probability over growing prefixes (scan order).

    Sequential LSB replacement gives the classic signature: p ≈ 1 at the start of
    the image that collapses once the prefix passes the end of the message. A
    curve that is high everywhere is usually large flat/saturated areas (a known
    false-positive source), so it is NOT counted as detection.
    """
    arr = _rgb(img)
    curves = [_chi_curve(arr[..., c].reshape(-1), steps) for c in range(3)]
    flags = [cv[0] > 0.99 and cv[0] - cv[-1] > 0.5 for cv in curves]
    best = max(range(3), key=lambda c: (flags[c], curves[c][0] - curves[c][-1]))
    head, tail = curves[best][0], curves[best][-1]
    return {"curve": [round(v, 4) for v in curves[best]], "channel": "RGB"[best],
            "head_probability": round(head, 4), "tail_probability": round(tail, 4), "detected": any(flags)}


# --------------------------------------------------------------------------- RS analysis
def _rs_counts(ch: np.ndarray, mask: np.ndarray) -> tuple[float, float]:
    g = ch[:, : (ch.shape[1] // 4) * 4].reshape(-1, 4).astype(np.int32)
    f0 = np.abs(np.diff(g, axis=1)).sum(1)
    m = np.broadcast_to(mask, g.shape)
    flipped = g.copy()
    pos, neg = m == 1, m == -1
    flipped[pos] = flipped[pos] ^ 1                          # F1
    flipped[neg] = ((flipped[neg] + 1) ^ 1) - 1              # F-1
    f1 = np.abs(np.diff(flipped, axis=1)).sum(1)
    return float((f1 > f0).mean()), float((f1 < f0).mean())


def rs_analysis(img: Image.Image) -> dict:
    arr = _rgb(img)
    M = np.array([0, 1, 1, 0])
    estimates = []
    for c in range(3):
        ch = arr[..., c]
        inv = ch ^ 1
        rm, sm = _rs_counts(ch, M)
        rmm, smm = _rs_counts(ch, -M)
        rm1, sm1 = _rs_counts(inv, M)
        rmm1, smm1 = _rs_counts(inv, -M)
        d0, d1, dm0, dm1 = rm - sm, rm1 - sm1, rmm - smm, rmm1 - smm1
        a, b, cc = 2 * (d1 + d0), (dm0 - dm1 - d1 - 3 * d0), (d0 - dm0)
        if abs(a) < 1e-12:
            x = -cc / b if abs(b) > 1e-12 else 0.0
        else:
            disc = b * b - 4 * a * cc
            if disc < 0:
                estimates.append(0.0)
                continue
            roots = [(-b + np.sqrt(disc)) / (2 * a), (-b - np.sqrt(disc)) / (2 * a)]
            x = min(roots, key=abs)
        p = x / (x - 0.5) if abs(x - 0.5) > 1e-9 else 0.0
        estimates.append(float(np.clip(p, 0, 1)))
    rate = float(np.mean(estimates))
    return {"per_channel": [round(e, 4) for e in estimates], "estimated_rate": round(rate, 4),
            "detected": rate > 0.05}


# --------------------------------------------------------------------------- Sample Pair Analysis
def _spa_channel(ch: np.ndarray) -> float:
    ch = ch.astype(np.int64)
    r, s = ch[:, :-1].ravel(), ch[:, 1:].ravel()          # horizontally adjacent sample pairs
    even = (s % 2 == 0)
    x = np.count_nonzero((even & (r < s)) | (~even & (r > s)))
    y = np.count_nonzero((even & (r > s)) | (~even & (r < s)))
    k = np.count_nonzero((s // 2) == (r // 2))           # pairs that differ only in the LSB (or are equal)
    if k == 0:
        return 0.0
    a, b, c = 2 * k, 2 * (2 * x - r.size), y - x
    disc = b * b - 4 * a * c
    if disc < 0:
        return 0.0
    root = min((-b + np.sqrt(disc)) / (2 * a), (-b - np.sqrt(disc)) / (2 * a))
    return float(np.clip(root, 0, 1))


def sample_pair_analysis(img: Image.Image) -> dict:
    arr = _rgb(img)
    est = [_spa_channel(arr[..., c]) for c in range(3)]
    rate = float(np.mean(est))
    return {"per_channel": [round(e, 4) for e in est], "estimated_rate": round(rate, 4), "detected": rate > 0.025}


# --------------------------------------------------------------------------- visual + metrics
def lsb_plane(img: Image.Image) -> Image.Image:
    arr = _rgb(img)
    return Image.fromarray(((arr & 1) * 255).astype(np.uint8))


def psnr(a: Image.Image, b: Image.Image) -> float:
    x, y = _rgb(a).astype(np.float64), _rgb(b).astype(np.float64)
    mse = float(((x - y) ** 2).mean())
    return float("inf") if mse == 0 else round(10 * np.log10(255 ** 2 / mse), 2)


def ssim(a: Image.Image, b: Image.Image) -> float:
    x = np.array(a.convert("L"), dtype=np.float64)
    y = np.array(b.convert("L"), dtype=np.float64)
    c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
    f = lambda z: ndimage.uniform_filter(z, 7)
    mx, my = f(x), f(y)
    sxx, syy, sxy = f(x * x) - mx * mx, f(y * y) - my * my, f(x * y) - mx * my
    s = ((2 * mx * my + c1) * (2 * sxy + c2)) / ((mx * mx + my * my + c1) * (sxx + syy + c2))
    return round(float(s.mean()), 6)


def analyze_image(img: Image.Image) -> dict:
    chi = chi_square_attack(img)
    rs = rs_analysis(img)
    spa = sample_pair_analysis(img)
    # RS and SPA are the primary (quantitative) detectors; chi-square alone has false positives
    # on saturated/flat regions, so it may only *corroborate* a weak RS/SPA signal.
    votes = int(rs["detected"]) + int(spa["detected"])
    suspicious = votes >= 1 or (chi["detected"] and max(rs["estimated_rate"], spa["estimated_rate"]) > 0.015)
    verdict = "LSB-replacement stego likely" if suspicious else "no LSB-replacement detected"
    return {"chi_square": chi, "rs": rs, "spa": spa, "detectors_agreeing": votes,
            "verdict": verdict, "detected": suspicious,
            "note": "These attacks target LSB replacement; adaptive LSB matching (StegoVault) is designed to evade them."}


# --------------------------------------------------------------------------- the ORIGINAL algorithm (for comparison only)
def legacy_embed(img: Image.Image, data: bytes) -> Image.Image:
    """Re-implementation of the v1 tool: sequential LSB replacement in the red channel from pixel (0,0)."""
    arr = _rgb(img).copy()
    bits = np.unpackbits(np.frombuffer(data + b"\x00", dtype=np.uint8))
    red = arr[..., 0].reshape(-1)
    n = min(len(bits), red.size)
    red[:n] = (red[:n] & 0xFE) | bits[:n]
    arr[..., 0] = red.reshape(arr.shape[:2])
    return Image.fromarray(arr)


# --------------------------------------------------------------------------- batch scanning
IMAGE_SUFFIXES = {".png", ".bmp", ".tif", ".tiff", ".gif", ".jpg", ".jpeg", ".webp"}


def scan_folder(folder, recursive: bool = False) -> list[dict]:
    """Run every detector on every image in a folder (forensics triage)."""
    from pathlib import Path
    root = Path(folder)
    files = sorted(p for p in (root.rglob("*") if recursive else root.glob("*"))
                   if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES)
    rows = []
    for f in files:
        try:
            with Image.open(f) as im:
                im.load()
                res = analyze_image(im)
                size = f"{im.width}x{im.height}"
            rows.append({"file": str(f.relative_to(root)), "size": size,
                         "rs_rate": res["rs"]["estimated_rate"], "spa_rate": res["spa"]["estimated_rate"],
                         "chi_head": res["chi_square"]["head_probability"],
                         "detectors_agreeing": res["detectors_agreeing"], "verdict": res["verdict"],
                         "suspicious": res["detected"],
                         "note": "lossy JPEG: LSB stego would not survive here" if f.suffix.lower() in (".jpg", ".jpeg", ".webp") else ""})
        except Exception as e:                                # unreadable / corrupt image
            rows.append({"file": str(f.relative_to(root)), "size": "", "rs_rate": None, "spa_rate": None,
                         "chi_head": None, "detectors_agreeing": 0, "verdict": f"error: {e}", "suspicious": False, "note": ""})
    rows.sort(key=lambda r: (not r["suspicious"], -(r["rs_rate"] or 0)))
    return rows
