"""Image, audio and video carriers. All share the same encrypted, scattered core."""
from __future__ import annotations

import io
import os
import tempfile
import wave
from pathlib import Path

import numpy as np
from PIL import Image

from . import core
from .core import Payload

LOSSY_IMAGE = {".jpg", ".jpeg", ".webp", ".heic", ".avif"}


# =========================================================================== IMAGE
def _image_planes(img: Image.Image) -> tuple[np.ndarray, Image.Image, str]:
    """Return (H x W x C uint8 array of carrier channels, original image, mode). Alpha is never touched."""
    if img.mode in ("RGB", "L"):
        return np.array(img, dtype=np.uint8), img, img.mode
    if img.mode in ("RGBA", "LA"):
        return np.array(img, dtype=np.uint8), img, img.mode
    if img.mode == "P" and "transparency" in img.info:
        conv = img.convert("RGBA")
        return np.array(conv, dtype=np.uint8), conv, "RGBA"
    conv = img.convert("RGB")
    return np.array(conv, dtype=np.uint8), conv, "RGB"


def _carrier_view(arr: np.ndarray, mode: str) -> np.ndarray:
    if mode == "RGBA":
        return arr[..., :3].reshape(-1)
    if mode == "LA":
        return arr[..., :1].reshape(-1)
    return arr.reshape(-1)


def image_capacity(img: Image.Image) -> int:
    arr, _, mode = _image_planes(img)
    return core.capacity_bytes(_carrier_view(arr, mode).size)


def hide_in_image(cover: Image.Image, payload: Payload, password: str, n: int = core.SCRYPT_N) -> tuple[Image.Image, dict]:
    arr, _, mode = _image_planes(cover)
    arr = arr.copy()
    if mode in ("RGBA", "LA"):
        chans = 3 if mode == "RGBA" else 1
        carrier = np.ascontiguousarray(arr[..., :chans]).reshape(-1)
        stats = core.hide_in_array(carrier, payload, password, 0, 255, n)
        arr[..., :chans] = carrier.reshape(arr.shape[:-1] + (chans,))
    else:
        flat = arr.reshape(-1)
        stats = core.hide_in_array(flat, payload, password, 0, 255, n)
        arr = flat.reshape(arr.shape)
    out = Image.fromarray(arr, mode=mode)
    stats.update({"carrier": "image", "mode": mode, "size": f"{cover.width}x{cover.height}"})
    return out, stats


def reveal_from_image(img: Image.Image, password: str, n: int = core.SCRYPT_N) -> Payload:
    arr, _, mode = _image_planes(img)
    return core.reveal_from_array(np.ascontiguousarray(_carrier_view(arr, mode)), password, n)


def save_png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=False)
    return buf.getvalue()


# =========================================================================== AUDIO (PCM WAV)
_DTYPES = {1: (np.uint8, 0, 255), 2: (np.int16, -32768, 32767), 4: (np.int32, -2**31, 2**31 - 1)}


def _read_wav(data: bytes):
    with wave.open(io.BytesIO(data), "rb") as w:
        params = w.getparams()
        frames = w.readframes(w.getnframes())
    if params.sampwidth not in _DTYPES or params.comptype != "NONE":
        raise core.StegoError("only uncompressed 8/16/32-bit PCM WAV is supported")
    dt, lo, hi = _DTYPES[params.sampwidth]
    return params, np.frombuffer(frames, dtype=dt).copy(), lo, hi


def _write_wav(params, samples: np.ndarray) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setparams(params)
        w.writeframes(samples.tobytes())
    return buf.getvalue()


def audio_capacity(data: bytes) -> int:
    return core.capacity_bytes(_read_wav(data)[1].size)


def hide_in_wav(data: bytes, payload: Payload, password: str, n: int = core.SCRYPT_N) -> tuple[bytes, dict]:
    params, s, lo, hi = _read_wav(data)
    stats = core.hide_in_array(s, payload, password, lo, hi, n)
    stats.update({"carrier": "audio", "channels": params.nchannels, "rate": params.framerate,
                  "bits": params.sampwidth * 8, "duration_s": round(params.nframes / params.framerate, 2)})
    return _write_wav(params, s), stats


def reveal_from_wav(data: bytes, password: str, n: int = core.SCRYPT_N) -> Payload:
    return core.reveal_from_array(_read_wav(data)[1], password, n)


# =========================================================================== VIDEO (lossless)
VIDEO_FRAMES_USED = 60      # carrier = first N frames (fixed, so the decoder knows the domain)
LOSSLESS_CODECS = [("FFV1", ".mkv"), ("FFV1", ".avi"), ("HFYU", ".avi"), ("png ", ".avi")]


def _cv2():
    try:
        import cv2
        return cv2
    except ImportError as exc:
        raise core.StegoError("video support needs opencv-python: pip install opencv-python") from exc


def _read_frames(path: str):
    cv2 = _cv2()
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        raise core.StegoError("cannot open video")
    fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
    frames = []
    while True:
        ok, f = cap.read()
        if not ok:
            break
        frames.append(f)
    cap.release()
    if not frames:
        raise core.StegoError("video has no frames")
    return frames, fps


def video_capacity(path: str) -> int:
    frames, _ = _read_frames(path)
    used = min(len(frames), VIDEO_FRAMES_USED)
    return core.capacity_bytes(used * frames[0].size)


def hide_in_video(src_path: str, dst_path: str, payload: Payload, password: str, n: int = core.SCRYPT_N) -> dict:
    """Writes a LOSSLESS video (FFV1/HuffYUV). Lossy codecs (XVID/H.264) destroy LSB data,
    which is why the original tool's video mode could never decode."""
    cv2 = _cv2()
    frames, fps = _read_frames(src_path)
    used = min(len(frames), VIDEO_FRAMES_USED)
    block = np.ascontiguousarray(np.stack(frames[:used]))
    flat = block.reshape(-1)
    stats = core.hide_in_array(flat, payload, password, 0, 255, n)
    block = flat.reshape(block.shape)
    h, w = frames[0].shape[:2]
    dst = Path(dst_path)
    for fourcc, ext in LOSSLESS_CODECS:
        out_path = str(dst.with_suffix(ext))
        wr = cv2.VideoWriter(out_path, cv2.VideoWriter_fourcc(*fourcc), fps, (w, h))
        if not wr.isOpened():
            continue
        for i, f in enumerate(frames):
            wr.write(block[i] if i < used else f)
        wr.release()
        stats.update({"carrier": "video", "codec": fourcc.strip(), "output": out_path, "frames": len(frames),
                      "frames_used": used, "resolution": f"{w}x{h}", "note": "audio track is not preserved"})
        return stats
    raise core.StegoError("no lossless video codec (FFV1/HFYU) available in this OpenCV build")


def reveal_from_video(path: str, password: str, n: int = core.SCRYPT_N) -> Payload:
    frames, _ = _read_frames(path)
    used = min(len(frames), VIDEO_FRAMES_USED)
    return core.reveal_from_array(np.ascontiguousarray(np.stack(frames[:used])).reshape(-1), password, n)


# =========================================================================== dispatch by file type
IMAGE_EXT = {".png", ".bmp", ".tif", ".tiff", ".gif", ".jpg", ".jpeg", ".webp"}
AUDIO_EXT = {".wav"}
VIDEO_EXT = {".mp4", ".avi", ".mkv", ".mov", ".webm"}


def kind_of(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in IMAGE_EXT:
        return "image"
    if ext in AUDIO_EXT:
        return "audio"
    if ext in VIDEO_EXT:
        return "video"
    raise core.StegoError(f"unsupported file type '{ext}'")


def hide_file(cover_name: str, cover: bytes, payload: Payload, password: str, n: int = core.SCRYPT_N) -> tuple[bytes, str, dict]:
    """Bytes in → (stego bytes, suggested filename, stats). Used by CLI, web and GUI."""
    stem = Path(cover_name).stem
    kind = kind_of(cover_name)
    if kind == "image":
        img = Image.open(io.BytesIO(cover))
        img.load()
        out, stats = hide_in_image(img, payload, password, n)
        if Path(cover_name).suffix.lower() in LOSSY_IMAGE:
            stats["warning"] = "Cover was a lossy JPEG/WebP; output is saved as PNG (never re-save it as JPEG)."
        return save_png(out), f"{stem}_stego.png", stats
    if kind == "audio":
        data, stats = hide_in_wav(cover, payload, password, n)
        return data, f"{stem}_stego.wav", stats
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "in" + Path(cover_name).suffix)
        Path(src).write_bytes(cover)
        stats = hide_in_video(src, os.path.join(td, "out.mkv"), payload, password, n)
        out = Path(stats["output"])
        data = out.read_bytes()
        stats["output"] = f"{stem}_stego{out.suffix}"
        return data, stats["output"], stats


def reveal_file(name: str, data: bytes, password: str, n: int = core.SCRYPT_N) -> Payload:
    kind = kind_of(name)
    if kind == "image":
        img = Image.open(io.BytesIO(data))
        img.load()
        return reveal_from_image(img, password, n)
    if kind == "audio":
        return reveal_from_wav(data, password, n)
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "v" + Path(name).suffix)
        Path(p).write_bytes(data)
        return reveal_from_video(p, password, n)


def capacity_of(name: str, data: bytes) -> int:
    kind = kind_of(name)
    if kind == "image":
        return image_capacity(Image.open(io.BytesIO(data)))
    if kind == "audio":
        return audio_capacity(data)
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "v" + Path(name).suffix)
        Path(p).write_bytes(data)
        return video_capacity(p)
