---
name: stegoscan
description: Finds hidden data in image files (PNG, JPEG, GIF, BMP, WebP, TIFF). Use when the user asks whether an image hides a message or file, is solving a CTF steganography or forensics challenge, or wants to triage a folder of images. Checks appended data, embedded files, text chunks, metadata, edited PNG dimensions and LSB steganography, and can extract what it finds. Offline; never changes the input.
---

# StegoScan: hidden data finder for images

StegoScan runs the checks a forensics analyst or CTF player would run first on a
suspicious image, in one command, and explains what it found in plain words.
It needs only `numpy` and `Pillow`, never modifies the input file and makes no
network requests.

## When to use

- "Is there something hidden in this image?"
- A CTF challenge gives an image and asks for a flag.
- Triage: scan a folder of images and list the suspicious ones first.
- Checking a photo before sharing it (metadata, GPS, comments).

## Setup

```bash
pip install numpy pillow
```

## Run it

```bash
# One image, readable report
python scripts/scan_image.py image.png --format text

# JSON for further processing
python scripts/scan_image.py image.png

# Save everything found (appended files, text chunks, LSB payloads)
python scripts/scan_image.py image.png --extract-dir extracted/

# Save a black-and-white picture of the least significant bits
python scripts/scan_image.py image.png --lsb-plane lsb.png

# Every image in a folder, most suspicious first
python scripts/scan_image.py images/ --format text --recursive
```

Work on a copy if the user wants to keep the original untouched; the script only
reads it, but extracted files are written to the folder you choose.

## What it checks

| Area | Checks |
|---|---|
| File structure | Data after the end of the image (PNG IEND, JPEG EOI, GIF trailer, BMP size), embedded ZIP/RAR/7z/gzip/PDF/PNG/ELF and other signatures, file type vs extension |
| PNG chunks | tEXt / zTXt / iTXt text (decompressed), unknown or private chunks, CRC errors, edited IHDR width/height with the real size recovered from the checksum |
| Metadata | JPEG comments, EXIF description/artist/comment/XP fields, GPS presence |
| Strings | Flag patterns such as `flag{...}` or `picoCTF{...}`, base64 that decodes to text, URLs |
| LSB extraction | Least significant bits read in common orders (RGB, RGBA, single channel, column order, bit 1; MSB/LSB first), including 2- and 4-byte length prefixes, reported when they form text, a flag or a known file type |
| LSB statistics | Chi-square attack (Westfeld and Pfitzmann), RS analysis (Fridrich et al.) and Sample Pair Analysis (Dumitrescu et al.) for LSB replacement in lossless images |

## How to report back

1. Lead with the verdict: `hidden data found`, `suspicious` or `nothing hidden detected`.
2. List each `high` finding with its evidence: what was found, where (offset or
   bit order) and a preview. If `--extract-dir` was used, say which files were
   saved and what they are (for a ZIP, list its contents with `unzip -l`).
3. Mention `medium` findings as things worth a second look, and `info` items
   (metadata, comments, GPS) briefly.
4. Suggest the next step when the result points somewhere:
   - appended or embedded archive: extract it and inspect the files;
   - edited PNG height/width: fix IHDR to the recovered size (and recompute the CRC) to see the hidden part;
   - JPEG with no findings: DCT-domain tools such as steghide, outguess or stegseek may be needed, often with a password from the challenge;
   - statistics flag LSB replacement but no readable payload: the message may be encrypted or in an unusual bit order.

## Limits (say these when relevant)

- A clean result does not prove the image is clean. Encrypted, keyed or LSB
  *matching* embedding (for example StegoVault, which this skill grew out of) is
  designed to beat these statistical tests.
- LSB tests are skipped for lossy JPEG and WebP, because LSB hiding cannot survive
  lossy compression there.
- RS and SPA statistics are unreliable on noise-like images; the script detects
  this and does not count them.
- It does not crack passwords or brute-force tools like steghide.

## Examples

`examples/` has a clean image and four images with hidden data:

```bash
python scripts/scan_image.py examples --format text
```

| File | What is hidden |
|---|---|
| `clean.png` | nothing |
| `lsb_text.png` | a flag in the red channel's least significant bits |
| `text_chunk.png` | a flag in a PNG text chunk |
| `appended_zip.png` | a ZIP file after the end of the PNG |
| `edited_height.png` | the height was reduced to hide the bottom of the picture |
