"""
StegoVault desktop GUI (PyQt5), the successor of the original 'code DP.py'.
Same Image / Audio / Video tabs, now on top of the encrypted core.

    pip install PyQt5
    python -m stegovault gui
"""
from __future__ import annotations

import sys
from pathlib import Path

from PyQt5 import QtCore, QtGui, QtWidgets

from . import analysis, carriers, core

FILTERS = {
    "image": "Images (*.png *.bmp *.tif *.tiff *.jpg *.jpeg *.webp *.gif)",
    "audio": "WAV audio (*.wav)",
    "video": "Video (*.mp4 *.avi *.mkv *.mov)",
}

STYLE = """
QWidget { background:#16141d; color:#ece9f5; font: 10pt 'Segoe UI'; }
QLineEdit, QPlainTextEdit { background:#0c0b10; border:1px solid #2c2838; border-radius:6px; padding:6px; }
QPushButton { background:#7c3aed; border:0; border-radius:6px; padding:8px 14px; font-weight:bold; }
QPushButton:hover { background:#8b5cf6; }
QPushButton#secondary { background:#2c2838; }
QTabBar::tab { background:#1f1c29; padding:8px 18px; border-top-left-radius:6px; border-top-right-radius:6px; }
QTabBar::tab:selected { background:#7c3aed; }
QLabel#out { background:#0c0b10; border-radius:6px; padding:10px; }
"""


class CarrierTab(QtWidgets.QWidget):
    def __init__(self, kind: str):
        super().__init__()
        self.kind = kind
        lay = QtWidgets.QVBoxLayout(self)

        row = QtWidgets.QHBoxLayout()
        self.path = QtWidgets.QLineEdit(placeholderText=f"{kind.title()} file…")
        b = QtWidgets.QPushButton("Browse"); b.setObjectName("secondary"); b.clicked.connect(self.browse)
        row.addWidget(self.path); row.addWidget(b)
        lay.addLayout(row)

        self.cap = QtWidgets.QLabel("Capacity: n/a")
        lay.addWidget(self.cap)
        self.msg = QtWidgets.QPlainTextEdit(placeholderText="Secret message (or choose a file below)")
        self.msg.setMaximumHeight(110)
        lay.addWidget(self.msg)

        row2 = QtWidgets.QHBoxLayout()
        self.secret_file = QtWidgets.QLineEdit(placeholderText="…or a secret file to hide (optional)")
        b2 = QtWidgets.QPushButton("Choose"); b2.setObjectName("secondary"); b2.clicked.connect(self.choose_secret)
        row2.addWidget(self.secret_file); row2.addWidget(b2)
        lay.addLayout(row2)

        self.pw = QtWidgets.QLineEdit(placeholderText="Password (min 8 characters)", echoMode=QtWidgets.QLineEdit.Password)
        lay.addWidget(self.pw)

        btns = QtWidgets.QHBoxLayout()
        for text, fn in (("🔒 Encrypt && Hide", self.hide), ("🔓 Reveal", self.reveal)):
            x = QtWidgets.QPushButton(text); x.clicked.connect(fn); btns.addWidget(x)
        if kind == "image":
            x = QtWidgets.QPushButton("🔍 Steganalysis"); x.setObjectName("secondary"); x.clicked.connect(self.analyze)
            btns.addWidget(x)
        lay.addLayout(btns)

        self.out = QtWidgets.QLabel("Output:"); self.out.setObjectName("out")
        self.out.setWordWrap(True); self.out.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        lay.addWidget(self.out, 1)

    # -------------------------------------------------------------- helpers
    def busy(self, on: bool):
        if on:
            QtWidgets.QApplication.setOverrideCursor(QtGui.QCursor(QtCore.Qt.WaitCursor))
            QtWidgets.QApplication.processEvents()
        else:
            QtWidgets.QApplication.restoreOverrideCursor()

    def browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select file", "", FILTERS[self.kind])
        if p:
            self.path.setText(p)
            try:
                self.cap.setText(f"Capacity: {carriers.capacity_of(p, Path(p).read_bytes()):,} bytes")
            except Exception as e:
                self.cap.setText(f"Capacity: {e}")

    def choose_secret(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Secret file")
        if p:
            self.secret_file.setText(p)

    # -------------------------------------------------------------- actions
    def hide(self):
        src, pw = self.path.text(), self.pw.text()
        if not src or len(pw) < 8:
            self.out.setText("Choose a cover file and a password of at least 8 characters."); return
        if self.secret_file.text():
            sp = Path(self.secret_file.text())
            payload = core.Payload.from_file(sp.name, sp.read_bytes())
        elif self.msg.toPlainText().strip():
            payload = core.Payload.from_text(self.msg.toPlainText())
        else:
            self.out.setText("Type a message or choose a secret file."); return
        self.busy(True)
        try:
            data, name, stats = carriers.hide_file(src, Path(src).read_bytes(), payload, pw)
        except core.StegoError as e:
            self.busy(False); self.out.setText(f"✖ {e}"); return
        self.busy(False)
        dst, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save stego file", str(Path(src).with_name(name)))
        if not dst:
            return
        Path(dst).write_bytes(data)
        text = (f"✔ Saved {dst}\nSecret: {stats['payload_bytes']:,} B · capacity used {stats['usage_pct']}% · "
                f"{stats['samples_changed_pct']}% samples changed by ±1")
        if self.kind == "image":
            from PIL import Image
            a, b = Image.open(src), Image.open(dst)
            text += f"\nPSNR {analysis.psnr(a, b)} dB · SSIM {analysis.ssim(a, b)}"
        if "warning" in stats:
            text += f"\n⚠ {stats['warning']}"
        self.out.setText(text)

    def reveal(self):
        src, pw = self.path.text(), self.pw.text()
        if not src or not pw:
            self.out.setText("Choose the stego file and enter the password."); return
        self.busy(True)
        try:
            p = carriers.reveal_file(src, Path(src).read_bytes(), pw)
        except core.StegoError as e:
            self.busy(False); self.out.setText(f"✖ {e}"); return
        self.busy(False)
        if p.kind == core.KIND_TEXT:
            self.out.setText(f"✔ Decrypted message:\n\n{p.text}")
        else:
            dst, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save recovered file", p.filename or "recovered.bin")
            if dst:
                Path(dst).write_bytes(p.data)
                self.out.setText(f"✔ Recovered file saved to {dst} ({len(p.data):,} B)")

    def analyze(self):
        src = self.path.text()
        if not src:
            self.out.setText("Choose an image."); return
        from PIL import Image
        self.busy(True)
        res = analysis.analyze_image(Image.open(src))
        self.busy(False)
        self.out.setText(f"Verdict: {res['verdict']}\nRS estimated embedding rate: {res['rs']['estimated_rate']:.1%}\n"
                         f"Sample Pair Analysis rate: {res['spa']['estimated_rate']:.1%}\n"
                         f"Chi-square p (start, channel {res['chi_square']['channel']}): {res['chi_square']['head_probability']}")


class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("StegoVault: encrypted steganography")
        self.resize(760, 600)
        tabs = QtWidgets.QTabWidget()
        for k in ("image", "audio", "video"):
            tabs.addTab(CarrierTab(k), k.title())
        self.setCentralWidget(tabs)


def main():
    app = QtWidgets.QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    w = MainWindow()
    w.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
