# StegoVault: Encrypted, Steganalysis-Resistant Steganography

StegoVault hides **encrypted** messages or whole files inside images, WAV audio and video. It also ships the
**detectors** (chi-square attack, RS analysis and Sample Pair Analysis) that prove the hidden data is statistically invisible, while
classic LSB tools, including this project's own first version, get caught.


Hide, reveal and detect, all in a local web dashboard:

![stegovault dashboard](docs/screenshots/hide.png)

<p>
  <img src="docs/screenshots/steganalysis.png" width="49%">
  <img src="docs/screenshots/about_dark.png" width="49%">
</p>

The dashboard uses a clean white glass design with a light / dark toggle.

```
secret ──zlib──► AES-256-GCM ──► salt‖nonce‖len‖ciphertext ──► keyed Feistel scatter ──► ±1 LSB matching ──► cover
           (key = scrypt(password, random salt))      (positions = f(scrypt(password)))       (only where a bit differs)
```

## Results (real photographs, 25 % payload)

| Cover | Method | RS rate | SPA rate | PSNR | SSIM | Detected? |
|---|---|---|---|---|---|---|
| coffee.png | clean cover | 2.1 % | 0.9 % | n/a | n/a | no |
| coffee.png | **original v1** (sequential LSB replacement) | **24.0 %** | **11.4 %** | 57.6 dB | 0.9993 | **yes** |
| coffee.png | **StegoVault** | 2.4 % | 1.2 % | 57.6 dB | 0.9992 | no |
| cat.png | clean cover | 0.3 % | 0.4 % | n/a | n/a | no |
| cat.png | **original v1** | **18.8 %** | **9.8 %** | 57.6 dB | 0.9997 | **yes** |
| cat.png | **StegoVault** | 0.5 % | 0.6 % | 57.6 dB | 0.9994 | no |

Two independent estimators agree. RS analysis (Fridrich 2001) and Sample Pair Analysis (Dumitrescu 2003) both catch
the original method and both read StegoVault at the same level as an untouched photo. (Exact numbers vary slightly between runs because payloads are random.)

Both methods are equally invisible to the eye (same PSNR and SSIM). The difference is that StegoVault is **also invisible to statistics**.

## What changed from the original `code DP.py`

| | Original | StegoVault |
|---|---|---|
| Key derivation | `SHA-256(password)`: unsalted, billions of guesses per second on a GPU | **scrypt** (N=2¹⁵, r=8, p=1), random 128-bit salt |
| Cipher | Fernet (AES-128-CBC + HMAC) | **AES-256-GCM** |
| Bit placement | Red channel, from pixel (0,0), in order | **Keyed pseudo-random permutation** over every RGB sample |
| Embedding | LSB *replacement* → detected by chi-square and RS | **±1 LSB matching** → passes both |
| Payload | Text only, NUL-terminated (breaks on binary) | **Any file or text**, zlib-compressed, length-prefixed |
| Integrity | none | GCM tag: wrong password, tampering or "no data" all detected |
| Video | XVID re-encode **destroys the LSBs**, so decode could never work | **Lossless FFV1 / HuffYUV** (verified bit-exact) |
| Images | Crashed on RGBA / greyscale; JPEG input silently corrupted | RGB, RGBA (alpha untouched), L, LA, P; JPEG covers saved as PNG with a warning |
| Speed | Python loops over every pixel | NumPy: 12 MP image + 500 KB in about 0.7 s |
| Login | Plain-text passwords in `auth.db` | Removed: the password *is* the key, and nothing is stored |
| Steganalysis | none | Chi-square, RS analysis, Sample Pair Analysis, LSB-plane view, PSNR, SSIM, folder-wide forensic scan |
| Interfaces | PyQt5 GUI | Web UI + CLI + PyQt5 GUI |
| Tests | none | 23 automated tests |

## Quick start (Windows)

```bat
cd StegoVault
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
run.bat                       :: web UI at http://127.0.0.1:5050
```

### Command line
```bat
python -m stegovault hide samples\cover_coffee.png -m "Meet at gate 3"      :: asks for a password
python -m stegovault hide samples\tone.wav -f secret.pdf
python -m stegovault reveal samples\cover_coffee_stego.png
python -m stegovault capacity samples\cover_cat.png
python -m stegovault analyze suspicious.png --lsb lsb.png
python -m stegovault compare samples\cover_coffee.png samples\cover_coffee_stego.png
python -m stegovault scan D:\Photos -r --csv report.csv                       :: forensic triage of a whole folder
python -m stegovault gui                                                     :: desktop app (pip install PyQt5)
python -m pytest -q                                                          :: 23 tests
```

## How it works

1. **Container**: the secret is compressed, then sealed with AES-256-GCM. The key comes from scrypt(password, random salt).
   The stream is `salt(16) ‖ nonce(12) ‖ length(4, masked) ‖ ciphertext+tag`.
2. **Locator key**: a second scrypt derivation (fixed salt) seeds a **6-round Feistel network** with cycle-walking.
   It maps bit *i* to a unique carrier position. Any prefix can be computed on its own, so the header can be read before the
   length is known, and memory stays O(payload) rather than O(image).
3. **LSB matching**: if the carrier's LSB already equals the bit, nothing changes (about 50 % of the time). Otherwise the value moves
   by +1 or −1 at random. LSB *replacement* (the v1 method) only ever toggles 2k↔2k+1, which creates the pair-of-values
   artefact chi-square detects and the asymmetry RS analysis measures. ±1 matching creates neither.
4. **Extraction**: recompute the positions, read the header and payload LSBs, then verify and decrypt. A wrong password gives
   different positions *and* a failed GCM tag.

## Limitations
- Any lossy re-encoding (JPEG save, WhatsApp/Instagram upload, MP3) destroys LSB data. Send stego files *as documents*.
- Modern deep-learning steganalysis (e.g. SRNet, Yedroudj-Net) can detect ±1 embedding at high payloads. Keep usage below ~10 %.
  Adaptive schemes (HUGO, S-UNIWARD) that embed in textured regions are the next step.
- The video mode re-encodes to lossless FFV1 (large files) and does not keep the audio track.

## Agent skill: StegoScan
`agent-skill/` packages the steganalysis side of this project as a SKILL.md skill for AI agents. It finds hidden data in
images: appended files, embedded archives, PNG text chunks and comments, edited PNG dimensions (real size recovered from
the checksum), flag strings, LSB messages, and the chi-square / RS / SPA statistics from `analysis.py`, rewritten without SciPy.
Offline and read-only; needs only numpy and Pillow.
Listed on Agensi: [https://www.agensi.io/skills/stegoscan-hidden-data-finder-for-images](https://www.agensi.io/skills/stegoscan-hidden-data-finder-for-images)

```bat
python agent-skill\scripts\scan_image.py agent-skill\examples --format text
```

## Project layout
```
stegovault/
  core.py       container, scrypt + AES-GCM, Feistel scatter, LSB matching
  carriers.py   image / WAV / video carriers + file-type dispatch
  analysis.py   chi-square, RS analysis, Sample Pair Analysis, LSB plane, PSNR, SSIM, folder scan, legacy v1 embedder
  webapp.py     local web UI (Flask)
  gui.py        PyQt5 desktop GUI
  __main__.py   CLI
samples/        CC0 cover images + test tone
tests/          pytest suite
legacy/         original code DP.py
agent-skill/    StegoScan: offline hidden-data finder packaged as an agent skill
```
