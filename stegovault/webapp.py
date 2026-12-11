"""StegoVault web UI: everything runs locally; files are processed in memory, nothing is stored."""
from __future__ import annotations

import base64
import io
import secrets

from flask import Flask, Response, render_template, request, session
from PIL import Image

from . import analysis, carriers, core

MAX_UPLOAD = 200 * 1024 * 1024


def create_app(scrypt_n: int = core.SCRYPT_N) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    app.secret_key = secrets.token_hex(32)

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return session["csrf"]
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check():
        if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
            return render_template("index.html", tab="hide", error="Session expired. Reload the page and try again."), 400

    @app.after_request
    def hdrs(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self' 'unsafe-inline'"
        return r

    def b64img(img: Image.Image, max_side: int = 900) -> str:
        img = img.copy()
        img.thumbnail((max_side, max_side))
        buf = io.BytesIO()
        img.save(buf, "PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    @app.get("/")
    def index():
        return render_template("index.html", tab=request.args.get("tab", "hide"))

    @app.post("/hide")
    def hide():
        cover = request.files.get("cover")
        pw = request.form.get("password", "")
        if not cover or not cover.filename:
            return render_template("index.html", tab="hide", error="Choose a cover file.")
        if len(pw) < 8:
            return render_template("index.html", tab="hide", error="Use a password of at least 8 characters.")
        if pw != request.form.get("password2", ""):
            return render_template("index.html", tab="hide", error="Passwords do not match.")
        secret_file = request.files.get("secret_file")
        if secret_file and secret_file.filename:
            payload = core.Payload.from_file(secret_file.filename, secret_file.read())
        elif request.form.get("message", "").strip():
            payload = core.Payload.from_text(request.form["message"])
        else:
            return render_template("index.html", tab="hide", error="Enter a message or choose a file to hide.")
        raw = cover.read()
        try:
            data, name, stats = carriers.hide_file(cover.filename, raw, payload, pw, scrypt_n)
        except core.StegoError as e:
            return render_template("index.html", tab="hide", error=str(e))
        extra = {}
        if stats["carrier"] == "image":
            a, b = Image.open(io.BytesIO(raw)), Image.open(io.BytesIO(data))
            extra = {"psnr": analysis.psnr(a, b), "ssim": analysis.ssim(a, b), "cover_img": b64img(a),
                     "stego_img": b64img(b), "lsb_cover": b64img(analysis.lsb_plane(a)),
                     "lsb_stego": b64img(analysis.lsb_plane(b)), "rs": analysis.rs_analysis(b)["estimated_rate"]}
        token = secrets.token_urlsafe(12)
        dl = app.config.setdefault("DOWNLOADS", {})
        while len(dl) >= 10:                      # keep memory bounded
            dl.pop(next(iter(dl)))
        dl[token] = (name, data)
        return render_template("index.html", tab="hide", result=stats, extra=extra, token=token, filename=name)

    @app.get("/download/<token>")
    def download(token):
        item = app.config.get("DOWNLOADS", {}).pop(token, None)
        if not item:
            return "Expired. Hide again.", 410
        name, data = item
        return Response(data, mimetype="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/reveal")
    def reveal():
        f = request.files.get("stego")
        if not f or not f.filename:
            return render_template("index.html", tab="reveal", error="Choose a file.")
        try:
            p = carriers.reveal_file(f.filename, f.read(), request.form.get("password", ""), scrypt_n)
        except core.StegoError as e:
            return render_template("index.html", tab="reveal", error=str(e))
        if p.kind == core.KIND_FILE:
            return Response(p.data, mimetype="application/octet-stream",
                            headers={"Content-Disposition": f'attachment; filename="{p.filename or "recovered.bin"}"'})
        return render_template("index.html", tab="reveal", revealed=p.text)

    @app.post("/analyze")
    def analyze():
        f = request.files.get("image")
        if not f or not f.filename:
            return render_template("index.html", tab="analyze", error="Choose an image.")
        try:
            img = Image.open(f.stream)
            img.load()
        except Exception:
            return render_template("index.html", tab="analyze", error="Not a readable image.")
        res = analysis.analyze_image(img)
        return render_template("index.html", tab="analyze", analysis=res, img=b64img(img),
                               lsb=b64img(analysis.lsb_plane(img)), name=f.filename)

    @app.post("/capacity")
    def capacity():
        f = request.files.get("cover")
        try:
            return {"ok": True, "bytes": carriers.capacity_of(f.filename, f.read())}
        except Exception as e:
            return {"ok": False, "error": str(e)}, 400

    return app


def main(port: int = 5050) -> None:
    print(f"[stegovault] http://127.0.0.1:{port}")
    create_app().run(host="127.0.0.1", port=port, debug=False)
