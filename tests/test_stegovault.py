"""StegoVault tests:  python -m pytest -q"""
import io
import os
import wave

import numpy as np
import pytest
from PIL import Image

from stegovault import analysis, carriers, core
from stegovault.webapp import create_app

N = 2 ** 12          # cheap scrypt for tests
PW = "correct horse battery"


def photo(w=320, h=240, seed=1):
    """Natural-looking test image: smooth gradients + texture + mild noise."""
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w]
    base = np.stack([128 + 60 * np.sin(x / 23.0) + 30 * np.cos(y / 17.0),
                     100 + 0.4 * x + 20 * np.sin((x + y) / 11.0),
                     90 + 0.5 * y + 25 * np.cos(x / 9.0)], -1)
    return Image.fromarray(np.clip(base + rng.normal(0, 4, base.shape), 0, 255).astype(np.uint8))


def wav_bytes(seconds=1, rate=16000, width=2):
    t = np.arange(rate * seconds) / rate
    s = (np.sin(2 * np.pi * 440 * t) * 9000).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(width); w.setframerate(rate); w.writeframes(s.tobytes())
    return buf.getvalue()


# ------------------------------------------------------------------ permutation
def test_scatter_is_a_permutation_and_prefix_stable():
    fk = core.Keys(b"k" * 32).feistel_keys()
    full = core.scatter_positions(0, 1000, 1000, fk)
    assert sorted(full.tolist()) == list(range(1000))
    assert np.array_equal(full[100:300], core.scatter_positions(100, 200, 1000, fk))


def test_different_password_different_positions():
    a = core.scatter_positions(0, 50, 10**6, core.Keys(b"a" * 32).feistel_keys())
    b = core.scatter_positions(0, 50, 10**6, core.Keys(b"b" * 32).feistel_keys())
    assert not np.array_equal(a, b)


# ------------------------------------------------------------------ images
@pytest.mark.parametrize("mode", ["RGB", "RGBA", "L", "P", "LA"])
def test_image_roundtrip_all_modes(mode):
    img = photo().convert(mode)
    out, _ = carriers.hide_in_image(img, core.Payload.from_text(f"hello {mode} ✓"), PW, N)
    back = Image.open(io.BytesIO(carriers.save_png(out)))
    assert carriers.reveal_from_image(back, PW, N).text == f"hello {mode} ✓"


def test_alpha_channel_untouched():
    img = photo().convert("RGBA")
    a = np.array(img); a[..., 3] = np.random.default_rng(0).integers(0, 256, a.shape[:2]); img = Image.fromarray(a)
    out, _ = carriers.hide_in_image(img, core.Payload.from_text("x" * 500), PW, N)
    assert np.array_equal(np.array(out)[..., 3], a[..., 3])


def test_changes_are_at_most_one():
    img = photo()
    out, _ = carriers.hide_in_image(img, core.Payload.from_file("r.bin", os.urandom(3000)), PW, N)
    diff = np.abs(np.array(out, dtype=int) - np.array(img, dtype=int))
    assert diff.max() == 1


def test_file_payload_roundtrip():
    data = os.urandom(8000)
    out, _ = carriers.hide_in_image(photo(), core.Payload.from_file("C:/x/report.pdf", data), PW, N)
    p = carriers.reveal_from_image(out, PW, N)
    assert p.kind == core.KIND_FILE and p.filename == "report.pdf" and p.data == data


def test_wrong_password_and_clean_image_rejected():
    out, _ = carriers.hide_in_image(photo(), core.Payload.from_text("s"), PW, N)
    with pytest.raises(core.WrongPasswordOrNoData):
        carriers.reveal_from_image(out, "nope", N)
    with pytest.raises(core.WrongPasswordOrNoData):
        carriers.reveal_from_image(photo(seed=5), PW, N)


def test_tampering_detected():
    out, _ = carriers.hide_in_image(photo(), core.Payload.from_text("integrity"), PW, N)
    arr = np.array(out)
    arr ^= 1                                   # flip every LSB
    with pytest.raises(core.StegoError):
        carriers.reveal_from_image(Image.fromarray(arr), PW, N)


def test_capacity_error():
    with pytest.raises(core.CapacityError):
        carriers.hide_in_image(photo(40, 30), core.Payload.from_file("b", os.urandom(4000)), PW, N)


def test_jpeg_cover_saved_as_png():
    buf = io.BytesIO(); photo().save(buf, "JPEG")
    data, name, stats = carriers.hide_file("holiday.jpg", buf.getvalue(), core.Payload.from_text("hi"), PW, N)
    assert name == "holiday_stego.png" and "warning" in stats
    assert carriers.reveal_file(name, data, PW, N).text == "hi"


# ------------------------------------------------------------------ audio / video
def test_wav_roundtrip():
    data, stats = carriers.hide_in_wav(wav_bytes(), core.Payload.from_text("audio ok"), PW, N)
    assert carriers.reveal_from_wav(data, PW, N).text == "audio ok"
    assert stats["bits"] == 16


def test_video_roundtrip(tmp_path):
    cv2 = pytest.importorskip("cv2")
    src = str(tmp_path / "in.avi")
    w = cv2.VideoWriter(src, cv2.VideoWriter_fourcc(*"FFV1"), 10, (96, 64))
    if not w.isOpened():
        pytest.skip("no FFV1 encoder")
    base = np.array(photo(96, 64))[..., ::-1]
    for i in range(8):
        w.write(np.clip(base.astype(int) + i, 0, 255).astype(np.uint8))
    w.release()
    stats = carriers.hide_in_video(src, str(tmp_path / "out.mkv"), core.Payload.from_text("video ok"), PW, N)
    assert carriers.reveal_from_video(stats["output"], PW, N).text == "video ok"


# ------------------------------------------------------------------ steganalysis
SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


@pytest.mark.parametrize("name", ["cover_coffee.png", "cover_cat.png"])
def test_rs_detects_legacy_but_not_stegovault(name):
    cover = Image.open(os.path.join(SAMPLES, name)).convert("RGB")      # real photographs (CC0)
    payload = os.urandom(int(carriers.image_capacity(cover) * 0.25))
    legacy = analysis.legacy_embed(cover, payload)
    sv, _ = carriers.hide_in_image(cover, core.Payload.from_file("x", payload), PW, N)
    r_cover = analysis.rs_analysis(cover)["estimated_rate"]
    r_legacy = analysis.rs_analysis(legacy)["estimated_rate"]
    r_sv = analysis.rs_analysis(sv)["estimated_rate"]
    assert r_legacy > 0.1 and r_legacy > r_cover + 0.08
    assert r_sv < r_cover + 0.03                 # indistinguishable from the clean cover
    assert analysis.analyze_image(legacy)["detected"]
    assert not analysis.analyze_image(cover)["detected"]
    assert not analysis.analyze_image(sv)["detected"]


def test_quality_metrics():
    cover = photo()
    sv, _ = carriers.hide_in_image(cover, core.Payload.from_text("q" * 1000), PW, N)
    assert analysis.psnr(cover, sv) > 50
    assert analysis.ssim(cover, sv) > 0.99
    assert analysis.psnr(cover, cover) == float("inf")


# ------------------------------------------------------------------ web
def test_web_flow():
    app = create_app(scrypt_n=N)
    c = app.test_client()
    assert c.get("/").status_code == 200
    with c.session_transaction() as s:
        s["csrf"] = "t"
    buf = io.BytesIO(); photo().save(buf, "PNG"); buf.seek(0)
    r = c.post("/hide", data={"csrf": "t", "cover": (buf, "c.png"), "message": "web secret",
                              "password": PW, "password2": PW}, content_type="multipart/form-data")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "Hidden successfully" in html
    token = html.split("/download/")[1].split('"')[0]
    stego = c.get(f"/download/{token}").data
    r = c.post("/reveal", data={"csrf": "t", "stego": (io.BytesIO(stego), "s.png"), "password": PW},
               content_type="multipart/form-data")
    assert "web secret" in r.get_data(as_text=True)
    r = c.post("/analyze", data={"csrf": "t", "image": (io.BytesIO(stego), "s.png")}, content_type="multipart/form-data")
    assert r.status_code == 200
    assert c.post("/hide", data={}).status_code == 400          # CSRF


@pytest.mark.parametrize("name", ["cover_coffee.png", "cover_cat.png"])
def test_spa_agrees_with_rs(name):
    cover = Image.open(os.path.join(SAMPLES, name)).convert("RGB")
    payload = os.urandom(int(carriers.image_capacity(cover) * 0.25))
    legacy = analysis.legacy_embed(cover, payload)
    sv, _ = carriers.hide_in_image(cover, core.Payload.from_file("x", payload), PW, N)
    s_cover = analysis.sample_pair_analysis(cover)["estimated_rate"]
    assert analysis.sample_pair_analysis(legacy)["detected"]
    assert analysis.sample_pair_analysis(legacy)["estimated_rate"] > s_cover + 0.05
    assert not analysis.sample_pair_analysis(sv)["detected"]
    assert analysis.analyze_image(legacy)["detectors_agreeing"] == 2


def test_scan_folder(tmp_path):
    cover = Image.open(os.path.join(SAMPLES, "cover_cat.png")).convert("RGB")
    analysis.legacy_embed(cover, os.urandom(carriers.image_capacity(cover) // 4)).save(tmp_path / "bad.png")
    cover.save(tmp_path / "clean.png")
    (tmp_path / "corrupt.png").write_bytes(b"xx")
    (tmp_path / "notes.txt").write_text("ignored")
    rows = analysis.scan_folder(tmp_path)
    assert [r["file"] for r in rows][0] == "bad.png" and rows[0]["suspicious"]
    assert {r["file"] for r in rows} == {"bad.png", "clean.png", "corrupt.png"}
    assert next(r for r in rows if r["file"] == "corrupt.png")["verdict"].startswith("error")
