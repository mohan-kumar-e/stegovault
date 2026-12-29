# StegoScan

Hidden data finder for images, packaged as an agent skill.

Point it at an image (or a folder of them) and it reports anything hidden:
files appended after the image ends, embedded archives, text chunks and
comments, edited PNG dimensions (with the real size recovered), flag strings,
messages in the least significant bits, and statistical signs of LSB
steganography. It can extract everything it finds.

- Offline, read-only: never changes the input and makes no network calls.
- Needs only `numpy` and `Pillow`.
- Works on PNG, JPEG, GIF, BMP, WebP and TIFF.

## Quick start

```bash
pip install numpy pillow
python scripts/scan_image.py examples --format text
```

```
StegoScan: examples/appended_zip.png
  PNG 240x160, 67830 bytes  ->  HIDDEN DATA FOUND
  [HIGH  ] 145 bytes after the end of the image: starts with a ZIP archive.
...
```

See `SKILL.md` for options and how the agent should explain results.

The statistical detectors (chi-square, RS analysis, Sample Pair Analysis) come
from the StegoVault project, rewritten here without SciPy.

## License

MIT
