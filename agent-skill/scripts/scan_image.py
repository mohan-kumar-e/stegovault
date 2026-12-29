#!/usr/bin/env python3
"""
StegoScan: find hidden data in image files.

Runs, offline:
  * file-structure checks: data appended after the image ends, files embedded
    inside the image (ZIP, RAR, 7z, PDF, another image...), text chunks,
    comments and metadata fields, unknown PNG chunks, CRC errors, and a file
    type that does not match its extension
  * statistical LSB steganalysis: chi-square attack, RS analysis and Sample Pair
    Analysis (for LSB replacement in lossless images)
  * simple LSB extraction: reads the least significant bits in common orders and
    reports anything that looks like text, a flag or a known file type

Needs only numpy and Pillow. Never modifies the input file and makes no network
requests.

Usage:
    python scan_image.py image.png
    python scan_image.py image.png --format text
    python scan_image.py image.png --extract-dir out/      # save anything found
    python scan_image.py image.png --lsb-plane plane.png   # save LSB visual
    python scan_image.py folder/ --format text             # scan every image in a folder
"""
from __future__ import annotations

import argparse
import json
import math
import re
import struct
import sys
import zlib
from pathlib import Path

try:
    import numpy as np
    from PIL import Image, ExifTags
except ImportError:  # pragma: no cover
    sys.exit("StegoScan needs numpy and Pillow:  pip install numpy pillow")

Image.MAX_IMAGE_PIXELS = 200_000_000

IMAGE_SUFFIXES = {".png", ".bmp", ".gif", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"}
LOSSY = {"JPEG", "WEBP"}

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"), (b"GIF89a", "GIF"),
    (b"BM", "BMP"),
    (b"II*\x00", "TIFF"), (b"MM\x00*", "TIFF"),
]

EMBEDDED_SIGS = [
    (b"PK\x03\x04", "ZIP archive (also docx/xlsx/apk/jar)"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b\x08", "gzip data"),
    (b"BZh91AY&SY", "bzip2 data"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF89a", "GIF image"), (b"GIF87a", "GIF image"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"OggS", "Ogg audio"),
    (b"ID3", "MP3 audio"),
    (b"fLaC", "FLAC audio"),
    (b"-----BEGIN ", "PEM key or certificate"),
    (b"<?xml", "XML document"),
    (b"#!/", "script"),
]

FLAG_RE = re.compile(rb"(?i)\b(?:flag|ctf|htb|thm|picoctf|[a-z]{2,10}ctf)\{[^\s{}]{3,120}\}")
B64_RE = re.compile(rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
URL_RE = re.compile(rb"https?://[^\s\"'<>\x00]{4,200}")
PRINTABLE = set(range(0x20, 0x7f)) | {9, 10, 13}

EXIF_TEXT_TAGS = {270: "ImageDescription", 315: "Artist", 33432: "Copyright", 305: "Software",
                  37510: "UserComment", 40091: "XPTitle", 40092: "XPComment", 40093: "XPAuthor",
                  40094: "XPKeywords", 40095: "XPSubject", 271: "Make", 272: "Model"}

STANDARD_PNG_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP",
                       b"sBIT", b"sRGB", b"cICP", b"mDCv", b"cLLi", b"tEXt", b"zTXt", b"iTXt",
                       b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf", b"tIME", b"acTL", b"fcTL",
                       b"fdAT", b"oFFs", b"pCAL", b"sCAL", b"sTER", b"dSIG", b"iDOT", b"caBX"}

KNOWN_PRIVATE_CHUNKS = {b"caBX": "C2PA content credentials (provenance metadata)"}


# ----------------------------------------------------------------------------- helpers
def short(b: bytes, n: int = 120) -> str:
    s = b[:n].decode("latin-1")
    s = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in s)
    return s + ("..." if len(b) > n else "")


def printable_ratio(b: bytes) -> float:
    return sum(c in PRINTABLE for c in b) / max(1, len(b))


def looks_like_text(b: bytes) -> bool:
    """Readable and varied, not a repeated byte pattern from a flat or gradient image."""
    if len(b) < 8 or printable_ratio(b) < 0.95:
        return False
    counts = {}
    for c in b:
        counts[c] = counts.get(c, 0) + 1
    letters = sum(chr(c).isalpha() or c == 32 for c in b) / len(b)
    return len(counts) >= 6 and max(counts.values()) / len(b) < 0.5 and letters >= 0.6


def detect_type(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return "unknown"


def interesting_text(b: bytes) -> dict:
    out = {}
    flags = sorted({m.group().decode("latin-1") for m in FLAG_RE.finditer(b)})
    if flags:
        out["flags"] = flags[:10]
    urls = sorted({m.group().decode("latin-1") for m in URL_RE.finditer(b)})
    if urls:
        out["urls"] = urls[:10]
    b64 = []
    for m in B64_RE.finditer(b):
        tok = m.group()
        if len(tok) % 4:
            continue
        try:
            import base64
            dec = base64.b64decode(tok, validate=True)
        except Exception:
            continue
        if len(dec) >= 6 and printable_ratio(dec) > 0.9:
            b64.append({"base64": short(tok, 60), "decoded": short(dec, 100)})
    if b64:
        out["base64_text"] = b64[:5]
    return out


# ----------------------------------------------------------------------------- report
class Report:
    def __init__(self):
        self.findings: list[dict] = []
        self.payloads: list[tuple[str, bytes]] = []

    def add(self, level: str, kind: str, detail: str, evidence=None):
        self.findings.append({"level": level, "check": kind, "detail": detail,
                              **({"evidence": evidence} if evidence not in (None, "", [], {}) else {})})


# ----------------------------------------------------------------------------- structure checks
def png_structure(data: bytes, r: Report) -> int | None:
    """Walk PNG chunks. Returns offset where the image really ends."""
    pos, end = 8, None
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        if pos + 12 + length > len(data):
            r.add("medium", "png_truncated", f"Chunk {short(ctype)} runs past the end of the file.")
            break
        crc = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0]
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            hint = ""
            if ctype == b"IHDR" and len(body) == 13:
                hint = " Dimensions in IHDR may have been edited to hide part of the picture."
                w0, h0 = struct.unpack(">II", body[:8])
                fixed = None
                for h in range(1, 10001):
                    if zlib.crc32(ctype + struct.pack(">II", w0, h) + body[8:]) & 0xFFFFFFFF == crc:
                        fixed = (w0, h)
                        break
                if not fixed:
                    for w in range(1, 10001):
                        if zlib.crc32(ctype + struct.pack(">II", w, h0) + body[8:]) & 0xFFFFFFFF == crc:
                            fixed = (w, h0)
                            break
                if fixed:
                    hint += (f" The checksum matches {fixed[0]}x{fixed[1]} (file says {w0}x{h0}): "
                             f"set those dimensions to see the full image.")
            r.add("high" if ctype == b"IHDR" else "medium", "png_crc_mismatch",
                  f"CRC error in {short(ctype)} chunk at offset {pos}.{hint}")
        if ctype == b"tEXt":
            key, _, val = body.partition(b"\x00")
            r.add("info", "png_text", f"Text chunk '{short(key, 40)}'", short(val, 300))
            r.payloads.append((f"tEXt_{short(key, 20)}.txt", val))
        elif ctype == b"zTXt":
            key, _, rest = body.partition(b"\x00")
            try:
                val = zlib.decompress(rest[1:])
            except Exception:
                val = b"(could not decompress)"
            r.add("info", "png_text", f"Compressed text chunk '{short(key, 40)}'", short(val, 300))
            r.payloads.append((f"zTXt_{short(key, 20)}.txt", val))
        elif ctype == b"iTXt":
            key, _, rest = body.partition(b"\x00")
            comp = rest[:1] == b"\x01"
            parts = rest[2:].split(b"\x00", 2)
            val = parts[2] if len(parts) == 3 else b""
            if comp:
                try:
                    val = zlib.decompress(val)
                except Exception:
                    pass
            r.add("info", "png_text", f"International text chunk '{short(key, 40)}'", short(val, 300))
            r.payloads.append((f"iTXt_{short(key, 20)}.txt", val))
        elif ctype in KNOWN_PRIVATE_CHUNKS:
            r.add("info", "png_metadata_chunk", f"{KNOWN_PRIVATE_CHUNKS[ctype]} ({length} bytes).")
        elif ctype not in STANDARD_PNG_CHUNKS:
            r.add("medium", "png_unknown_chunk",
                  f"Non-standard chunk '{short(ctype)}' ({length} bytes) can carry hidden data.", short(body, 120))
            r.payloads.append((f"chunk_{short(ctype)}_{pos}.bin", body))
        pos += 12 + length
        if ctype == b"IEND":
            end = pos
            break
    return end


def jpeg_structure(data: bytes, r: Report) -> int | None:
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xD9:
            return pos + 2
        seglen = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        seg = data[pos + 4:pos + 2 + seglen]
        if marker == 0xFE:
            r.add("info", "jpeg_comment", "JPEG comment segment", short(seg, 300))
            r.payloads.append(("jpeg_comment.txt", seg))
        if marker == 0xDA:  # start of scan: walk entropy-coded data to the EOI marker
            i = pos + 2 + seglen
            while i + 1 < len(data):
                if data[i] == 0xFF and data[i + 1] not in (0x00,) and not (0xD0 <= data[i + 1] <= 0xD7):
                    if data[i + 1] == 0xD9:
                        return i + 2
                    pos = i
                    break
                i += 1
            else:
                return None
            continue
        pos += 2 + seglen
    return None


def gif_end(data: bytes) -> int | None:
    try:
        flags = data[10]
        pos = 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
        while pos < len(data):
            b = data[pos]
            if b == 0x3B:
                return pos + 1
            if b == 0x21:  # extension
                pos += 2
                while data[pos]:
                    pos += data[pos] + 1
                pos += 1
            elif b == 0x2C:  # image descriptor
                f = data[pos + 9]
                pos += 10 + (3 * 2 ** ((f & 7) + 1) if f & 0x80 else 0) + 1
                while data[pos]:
                    pos += data[pos] + 1
                pos += 1
            else:
                return None
    except IndexError:
        return None
    return None


def structure_checks(path: Path, data: bytes, r: Report) -> str:
    ftype = detect_type(data)
    ext = path.suffix.lower().lstrip(".")
    ext_type = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "gif": "GIF", "bmp": "BMP",
                "webp": "WEBP", "tif": "TIFF", "tiff": "TIFF"}.get(ext)
    if ftype == "unknown":
        r.add("medium", "unknown_type", "File does not start with a known image signature.", short(data[:16]))
    elif ext_type and ext_type != ftype:
        r.add("medium", "extension_mismatch", f"Extension says {ext_type} but the content is {ftype}.")

    end = None
    if ftype == "PNG":
        end = png_structure(data, r)
    elif ftype == "JPEG":
        end = jpeg_structure(data, r)
    elif ftype == "GIF":
        end = gif_end(data)
    elif ftype == "BMP" and len(data) >= 6:
        end = struct.unpack("<I", data[2:6])[0] or None

    if end and end < len(data):
        extra = data[end:]
        if extra.strip(b"\x00"):
            kind = next((name for sig, name in EMBEDDED_SIGS if extra.startswith(sig)), None)
            r.add("high", "appended_data",
                  f"{len(extra)} bytes after the end of the image" + (f": starts with a {kind}" if kind else "") + ".",
                  short(extra, 120))
            r.payloads.append(("appended_data.bin", extra))

    seen = set()
    for sig, name in EMBEDDED_SIGS:
        start = 1
        while True:
            off = data.find(sig, start)
            if off < 0:
                break
            start = off + 1
            if name.endswith("image") and ftype == "JPEG" and sig.startswith(b"\xff\xd8"):
                continue
            if name in ("XML document", "script") and off < (end or len(data)):
                continue  # XMP metadata, short random matches inside compressed data
            if sig in (b"ID3", b"OggS", b"fLaC", b"\x1f\x8b\x08") and (end is None or off < end):
                continue  # too short to trust inside compressed pixel data
            key = (name, off)
            if key in seen:
                continue
            seen.add(key)
            where = "after the image ends" if end and off >= end else "inside the file"
            r.add("high" if not end or off >= end or name.endswith("archive") else "medium",
                  "embedded_file", f"{name} signature at offset {off} ({where}).")
            if len(seen) >= 15:
                break
    return ftype


def metadata_checks(img: Image.Image, r: Report):
    for k, v in (img.info or {}).items():
        if k in ("comment", "Comment", "Description", "Author", "Title", "Software") and v:
            val = v if isinstance(v, bytes) else str(v).encode("utf-8", "replace")
            if not any(f["check"] in ("png_text", "jpeg_comment") and short(val, 300) == f.get("evidence")
                       for f in r.findings):
                r.add("info", "metadata", f"Metadata field '{k}'", short(val, 300))
    try:
        exif = img.getexif()
    except Exception:
        exif = {}
    for tag, val in (exif or {}).items():
        if tag in EXIF_TEXT_TAGS and val:
            if isinstance(val, bytes):
                val = val.decode("utf-16-le", "replace") if tag >= 40091 else val.decode("latin-1")
            r.add("info", "exif", f"EXIF {EXIF_TEXT_TAGS[tag]}", str(val)[:300])
    try:
        gps = exif.get_ifd(0x8825) if exif else None
    except Exception:
        gps = None
    if gps:
        r.add("info", "exif_gps", "Photo contains GPS location data.")


# ----------------------------------------------------------------------------- statistics (from StegoVault)
def _gammq(a: float, x: float) -> float:
    """Regularised upper incomplete gamma Q(a, x) (chi-square survival without scipy)."""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:
        ap, s, d = a, 1.0 / a, 1.0 / a
        for _ in range(500):
            ap += 1
            d *= x / ap
            s += d
            if abs(d) < abs(s) * 1e-12:
                break
        return max(0.0, 1.0 - s * math.exp(-x + a * math.log(x) - gln))
    b, c, d = x + 1 - a, 1e300, 1 / (x + 1 - a)
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        h *= d * c
        if abs(d * c - 1) < 1e-12:
            break
    return min(1.0, math.exp(-x + a * math.log(x) - gln) * h)


def chi_square_attack(arr: np.ndarray, steps: int = 20) -> dict:
    curves = []
    for c in range(3):
        flat = arr[..., c].reshape(-1)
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
            curve.append(_gammq((int(mask.sum()) - 1) / 2, stat / 2))
        curves.append(curve)
    flags = [cv[0] > 0.99 and cv[0] - cv[-1] > 0.5 for cv in curves]
    best = max(range(3), key=lambda c: (flags[c], curves[c][0] - curves[c][-1]))
    return {"channel": "RGB"[best], "head_probability": round(curves[best][0], 4),
            "tail_probability": round(curves[best][-1], 4), "detected": any(flags)}


def _rs_counts(ch, mask):
    g = ch[:, : (ch.shape[1] // 4) * 4].reshape(-1, 4).astype(np.int32)
    f0 = np.abs(np.diff(g, axis=1)).sum(1)
    m = np.broadcast_to(mask, g.shape)
    flipped = g.copy()
    pos, neg = m == 1, m == -1
    flipped[pos] = flipped[pos] ^ 1
    flipped[neg] = ((flipped[neg] + 1) ^ 1) - 1
    f1 = np.abs(np.diff(flipped, axis=1)).sum(1)
    return float((f1 > f0).mean()), float((f1 < f0).mean())


def rs_analysis(arr: np.ndarray) -> dict:
    M = np.array([0, 1, 1, 0])
    est = []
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
                est.append(0.0)
                continue
            x = min(((-b + math.sqrt(disc)) / (2 * a), (-b - math.sqrt(disc)) / (2 * a)), key=abs)
        p = x / (x - 0.5) if abs(x - 0.5) > 1e-9 else 0.0
        est.append(float(np.clip(p, 0, 1)))
    rate = float(np.mean(est))
    return {"estimated_rate": round(rate, 4), "per_channel": [round(e, 4) for e in est], "detected": rate > 0.05}


def sample_pair_analysis(arr: np.ndarray) -> dict:
    est = []
    for c in range(3):
        ch = arr[..., c].astype(np.int64)
        r_, s_ = ch[:, :-1].ravel(), ch[:, 1:].ravel()
        even = s_ % 2 == 0
        x = np.count_nonzero((even & (r_ < s_)) | (~even & (r_ > s_)))
        y = np.count_nonzero((even & (r_ > s_)) | (~even & (r_ < s_)))
        k = np.count_nonzero((s_ // 2) == (r_ // 2))
        if k == 0:
            est.append(0.0)
            continue
        a, b, cc = 2 * k, 2 * (2 * x - r_.size), y - x
        disc = b * b - 4 * a * cc
        if disc < 0:
            est.append(0.0)
            continue
        root = min((-b + math.sqrt(disc)) / (2 * a), (-b - math.sqrt(disc)) / (2 * a))
        est.append(float(np.clip(root, 0, 1)))
    rate = float(np.mean(est))
    return {"estimated_rate": round(rate, 4), "per_channel": [round(e, 4) for e in est], "detected": rate > 0.025}


# ----------------------------------------------------------------------------- LSB extraction
def _bits_to_bytes(bits: np.ndarray, msb_first: bool = True, limit: int = 65536) -> bytes:
    bits = bits[: (min(len(bits), limit * 8) // 8) * 8]
    return np.packbits(bits, bitorder="big" if msb_first else "little").tobytes()


def lsb_extract(img: Image.Image, r: Report):
    mode = "RGBA" if "A" in img.getbands() else "RGB"
    arr = np.array(img.convert(mode), dtype=np.uint8)
    names = list(mode)
    variants = {}
    flat = arr.reshape(-1, len(mode))
    variants[f"{mode} interleaved, row order"] = (flat[:, :3] & 1).reshape(-1)
    if mode == "RGBA":
        variants["RGBA interleaved, row order"] = (flat & 1).reshape(-1)
    for i, n in enumerate(names):
        variants[f"{n} channel only"] = flat[:, i] & 1
    variants["RGB interleaved, column order"] = (arr.transpose(1, 0, 2)[..., :3] & 1).reshape(-1)
    variants["RGB bit 1 (second bit)"] = ((flat[:, :3] >> 1) & 1).reshape(-1)

    hits = []
    for label, bits in variants.items():
        for msb in (True, False):
            raw = _bits_to_bytes(bits, msb)
            head = raw[:64]
            reason, payload = None, raw
            for sig, name in EMBEDDED_SIGS[:9]:
                if raw.startswith(sig):
                    reason = f"starts with a {name} signature"
                    break
            if not reason and len(raw) >= 8:
                for skip in (4, 2):  # common length-prefixed formats
                    n = int.from_bytes(raw[:skip], "big")
                    if 8 <= n <= len(raw) - skip and looks_like_text(raw[skip:skip + min(n, 64)]):
                        reason, payload = f"{skip}-byte length prefix ({n}) followed by text", raw[skip:skip + n]
                        break
            if not reason and looks_like_text(head):
                txt = raw[: next((i for i, c in enumerate(raw) if c not in PRINTABLE), len(raw))]
                if len(txt) >= 8:
                    reason, payload = "readable text", txt
            m = FLAG_RE.search(raw)
            if m and not reason:
                reason, payload = "contains a flag pattern", m.group()
            if reason:
                hits.append({"order": f"{label}, {'MSB' if msb else 'LSB'}-first", "why": reason,
                             "preview": short(payload, 150)})
                r.payloads.append((f"lsb_{len(hits)}.bin", payload))
    for h in hits[:6]:
        r.add("high", "lsb_payload", f"Hidden data in least significant bits ({h['order']}): {h['why']}.", h["preview"])
    return len(hits)


# ----------------------------------------------------------------------------- main analysis
def scan(path: Path, extract_dir: Path | None = None, plane_out: Path | None = None) -> dict:
    data = path.read_bytes()
    r = Report()
    ftype = structure_checks(path, data, r)

    stats = None
    try:
        with Image.open(path) as img:
            img.load()
            size = f"{img.width}x{img.height}"
            fmt = img.format or ftype
            metadata_checks(img, r)
            if fmt in LOSSY:
                r.add("info", "lossy_format",
                      f"{fmt} is lossy: classic LSB hiding cannot survive it, so the LSB tests are skipped. "
                      "JPEG-specific tools (steghide, outguess, F5) would be needed for DCT-domain hiding.")
            else:
                n = lsb_extract(img, r)
                arr = np.array(img.convert("RGB"), dtype=np.uint8)
                if arr.shape[0] * arr.shape[1] >= 64 * 64:
                    chi, rs, spa = chi_square_attack(arr), rs_analysis(arr), sample_pair_analysis(arr)
                    votes = int(rs["detected"]) + int(spa["detected"])
                    suspicious = votes >= 1 or (chi["detected"] and max(rs["estimated_rate"], spa["estimated_rate"]) > 0.015)
                    g = arr.astype(np.float64).mean(axis=2)
                    a_, b_ = g[:, :-1].ravel(), g[:, 1:].ravel()
                    corr = float(np.corrcoef(a_, b_)[0, 1]) if a_.std() > 0 and b_.std() > 0 else 1.0
                    stats = {"chi_square": chi, "rs": rs, "spa": spa, "detectors_agreeing": votes,
                             "neighbour_correlation": round(corr, 3)}
                    if suspicious and corr < 0.5:
                        r.add("info", "lsb_statistics",
                              "Image looks like noise (neighbouring pixels are unrelated), so RS/SPA statistics are "
                              "unreliable here and are not counted.")
                    elif suspicious:
                        rate = max(rs["estimated_rate"], spa["estimated_rate"])
                        r.add("high" if votes == 2 else "medium", "lsb_statistics",
                              f"Statistical tests suggest LSB replacement (about {rate:.0%} of pixel values changed; "
                              f"{votes}/2 estimators agree).")
                    elif n == 0:
                        r.add("info", "lsb_statistics", "No statistical sign of LSB replacement.")
                if plane_out:
                    Image.fromarray(((arr & 1) * 255).astype(np.uint8)).save(plane_out)
    except Exception as e:
        size, fmt = "", ftype
        r.add("medium", "unreadable", f"Pillow could not decode the image: {e}")

    text_hits = interesting_text(data)
    if text_hits.get("flags"):
        r.add("high", "flag_string", "Flag-like string found in the raw file.", text_hits["flags"])
    if text_hits.get("base64_text"):
        r.add("medium", "base64_text", "Base64 that decodes to readable text.", text_hits["base64_text"])
    if text_hits.get("urls"):
        r.add("info", "urls", "URLs in the raw file (often normal metadata).", text_hits["urls"])

    order = {"high": 0, "medium": 1, "info": 2}
    r.findings.sort(key=lambda f: order[f["level"]])
    highs = sum(f["level"] == "high" for f in r.findings)
    meds = sum(f["level"] == "medium" for f in r.findings)
    if highs:
        verdict = "hidden data found"
    elif meds:
        verdict = "suspicious"
    else:
        verdict = "nothing hidden detected"

    saved = []
    if extract_dir and r.payloads:
        extract_dir.mkdir(parents=True, exist_ok=True)
        for name, blob in r.payloads:
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)
            out = extract_dir / f"{path.stem}_{safe}"
            out.write_bytes(blob)
            saved.append(str(out))

    return {"tool": "stegoscan", "file": str(path), "type": fmt, "size": size, "bytes": len(data),
            "verdict": verdict, "findings": r.findings, "statistics": stats,
            **({"extracted_files": saved} if saved else {}),
            "note": "Offline analysis; the input file is never changed. A clean result does not prove nothing is "
                    "hidden: encrypted, keyed or LSB-matching tools (like StegoVault) are designed to evade these tests."}


def as_text(rep: dict) -> str:
    lines = [f"StegoScan: {rep['file']}",
             f"  {rep['type']} {rep['size']}, {rep['bytes']} bytes  ->  {rep['verdict'].upper()}"]
    for f in rep["findings"]:
        lines.append(f"  [{f['level'].upper():6}] {f['detail']}")
        ev = f.get("evidence")
        if ev:
            for e in (ev if isinstance(ev, list) else [ev]):
                lines.append(f"           {json.dumps(e) if isinstance(e, dict) else e}")
    s = rep.get("statistics")
    if s:
        lines.append(f"  stats: RS {s['rs']['estimated_rate']:.3f}  SPA {s['spa']['estimated_rate']:.3f}  "
                     f"chi-square head p={s['chi_square']['head_probability']}")
    for p in rep.get("extracted_files", []):
        lines.append(f"  saved: {p}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Find hidden data in images (offline).")
    ap.add_argument("path", help="image file or folder")
    ap.add_argument("--format", choices=["json", "text"], default="json")
    ap.add_argument("--extract-dir", type=Path, help="save anything found (appended data, text chunks, LSB payloads)")
    ap.add_argument("--lsb-plane", type=Path, help="save a black/white image of the least significant bits")
    ap.add_argument("--recursive", action="store_true", help="with a folder: include subfolders")
    args = ap.parse_args()

    target = Path(args.path)
    if target.is_dir():
        files = sorted(p for p in (target.rglob("*") if args.recursive else target.glob("*"))
                       if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES)
        reports = [scan(f, args.extract_dir) for f in files]
        reports.sort(key=lambda x: ["hidden data found", "suspicious", "nothing hidden detected"].index(x["verdict"]))
        if args.format == "text":
            print("\n\n".join(as_text(x) for x in reports) or "No images found.")
        else:
            print(json.dumps(reports, indent=2, ensure_ascii=False))
        return
    if not target.is_file():
        sys.exit(f"Not found: {target}")
    rep = scan(target, args.extract_dir, args.lsb_plane)
    print(as_text(rep) if args.format == "text" else json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
