# Legacy code (v1)

code_DP_v1.py is the original PyQt5 tool, kept for before/after comparison.
Known issues: unsalted SHA-256 key, sequential LSB replacement (detected by RS analysis),
video mode uses lossy XVID so decoding can never succeed, crashes on RGBA images,
plaintext passwords in auth.db. See ../README.md.
