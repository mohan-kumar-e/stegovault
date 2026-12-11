"""
StegoVault command line

  python -m stegovault hide    cover.png  -m "secret text"      [-o out.png]
  python -m stegovault hide    cover.wav  -f secret.pdf          [-o out.wav]
  python -m stegovault reveal  stego.png  [-o recovered/]
  python -m stegovault capacity cover.png
  python -m stegovault analyze suspect.png [--lsb lsb_plane.png]
  python -m stegovault compare cover.png stego.png
  python -m stegovault scan    folder/ [--csv report.csv] [-r]       (forensic triage of many images)
  python -m stegovault web     [--port 5050]
  python -m stegovault gui                                    (needs PyQt5)

The password is asked interactively (hidden) unless --password is given.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from PIL import Image

from . import analysis, carriers, core


def _pw(a, confirm=False) -> str:
    if a.password:
        return a.password
    p = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat:   ") != p:
        sys.exit("passwords do not match")
    return p


def main() -> None:
    ap = argparse.ArgumentParser(prog="stegovault", description="Encrypted steganography + steganalysis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hide", help="hide a message or file")
    h.add_argument("cover"); g = h.add_mutually_exclusive_group(required=True)
    g.add_argument("-m", "--message"); g.add_argument("-f", "--file")
    h.add_argument("-o", "--out"); h.add_argument("--password")
    r = sub.add_parser("reveal", help="extract a hidden message or file")
    r.add_argument("stego"); r.add_argument("-o", "--out", default="."); r.add_argument("--password")
    c = sub.add_parser("capacity"); c.add_argument("cover")
    an = sub.add_parser("analyze", help="steganalysis (chi-square + RS)")
    an.add_argument("image"); an.add_argument("--lsb", help="save LSB-plane visualisation"); an.add_argument("--json", action="store_true")
    cm = sub.add_parser("compare", help="PSNR / SSIM between cover and stego"); cm.add_argument("a"); cm.add_argument("b")
    sc = sub.add_parser("scan", help="run all detectors on every image in a folder")
    sc.add_argument("folder"); sc.add_argument("--csv"); sc.add_argument("--json", action="store_true")
    sc.add_argument("-r", "--recursive", action="store_true")
    w = sub.add_parser("web"); w.add_argument("--port", type=int, default=5050)
    sub.add_parser("gui")
    a = ap.parse_args()

    try:
        if a.cmd == "hide":
            payload = core.Payload.from_text(a.message) if a.message else \
                core.Payload.from_file(a.file, Path(a.file).read_bytes())
            data, name, stats = carriers.hide_file(a.cover, Path(a.cover).read_bytes(), payload, _pw(a, True))
            out = Path(a.out) if a.out else Path(a.cover).with_name(name)
            if stats.get("carrier") == "video":
                out = out.with_suffix(Path(name).suffix)
            out.write_bytes(data)
            print(f"✔ hidden {stats['payload_bytes']:,} B → {out}   (capacity used {stats['usage_pct']}%, "
                  f"{stats['samples_changed_pct']}% of samples changed by ±1)")
            if "warning" in stats:
                print("⚠", stats["warning"])
        elif a.cmd == "reveal":
            p = carriers.reveal_file(a.stego, Path(a.stego).read_bytes(), _pw(a))
            if p.kind == core.KIND_TEXT:
                print(p.text)
            else:
                dst = Path(a.out) / (p.filename or "recovered.bin")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(p.data)
                print(f"✔ recovered file {dst} ({len(p.data):,} B)")
        elif a.cmd == "capacity":
            print(f"{carriers.capacity_of(a.cover, Path(a.cover).read_bytes()):,} bytes (before compression)")
        elif a.cmd == "analyze":
            img = Image.open(a.image)
            res = analysis.analyze_image(img)
            if a.lsb:
                analysis.lsb_plane(img).save(a.lsb)
            if a.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"chi-square : head p={res['chi_square']['head_probability']} (channel {res['chi_square']['channel']})")
                print(f"RS analysis: estimated embedding rate {res['rs']['estimated_rate']:.1%}  per channel {res['rs']['per_channel']}")
                print(f"SPA        : estimated embedding rate {res['spa']['estimated_rate']:.1%}  per channel {res['spa']['per_channel']}")
                print(f"verdict    : {res['verdict']}")
        elif a.cmd == "compare":
            x, y = Image.open(a.a), Image.open(a.b)
            print(f"PSNR {analysis.psnr(x, y)} dB   SSIM {analysis.ssim(x, y)}")
        elif a.cmd == "scan":
            rows = analysis.scan_folder(a.folder, a.recursive)
            if a.json:
                print(json.dumps(rows, indent=2))
            else:
                print(f"{'file':<40} {'RS':>7} {'SPA':>7}  verdict")
                for r in rows:
                    rs = f"{r['rs_rate']:.1%}" if r["rs_rate"] is not None else "-"
                    spa = f"{r['spa_rate']:.1%}" if r["spa_rate"] is not None else "-"
                    flag = "⚠ " if r["suspicious"] else "  "
                    print(f"{flag}{r['file'][:38]:<38} {rs:>7} {spa:>7}  {r['verdict']}")
                print(f"\n{sum(r['suspicious'] for r in rows)} of {len(rows)} images flagged")
            if a.csv:
                import csv
                with open(a.csv, "w", newline="", encoding="utf-8") as fh:
                    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["file"])
                    w.writeheader(); w.writerows(rows)
                print(f"report written to {a.csv}")
        elif a.cmd == "web":
            from .webapp import main as run
            run(a.port)
        elif a.cmd == "gui":
            from .gui import main as run
            run()
    except core.StegoError as e:
        sys.exit(f"✖ {e}")


if __name__ == "__main__":
    main()
