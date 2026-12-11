"""
StegoVault core: encryption container + keyed scattering + LSB matching.

Pipeline (hide):
    secret (text or any file)
      → zlib compress
      → AES-256-GCM encrypt, key = scrypt(password, random salt)        [confidentiality + integrity]
      → stream = salt ‖ nonce ‖ masked length ‖ ciphertext
      → bits scattered over the cover at positions P = Feistel_k(0..n)    [k = scrypt(password, fixed salt)]
      → each carrier sample adjusted by ±1 (LSB *matching*) where needed  [defeats chi-square / RS attacks]

Compared with the original tool:
  * sequential LSB *replacement* from pixel (0,0)  → keyed pseudo-random scattering + ±1 matching
  * Fernet with key = SHA-256(password)             → scrypt (memory-hard, salted) + AES-256-GCM
  * NUL-terminated string, text only                → length-prefixed binary, any file, compressed
  * crashes on RGBA / greyscale images              → RGB, RGBA (alpha untouched), L, P
"""
from __future__ import annotations

import hashlib
import os
import struct
import zlib
from dataclasses import dataclass

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = 2
SALT_LEN, NONCE_LEN, LEN_LEN, TAG_LEN = 16, 12, 4, 16
HEADER_BYTES = SALT_LEN + NONCE_LEN + LEN_LEN
LOCATOR_SALT = b"StegoVault/v2/locator"
SCRYPT_N = 2 ** 15

KIND_TEXT, KIND_FILE = 0, 1


class StegoError(Exception):
    pass


class WrongPasswordOrNoData(StegoError):
    pass


class CapacityError(StegoError):
    pass


# --------------------------------------------------------------------------- payload
@dataclass
class Payload:
    kind: int
    data: bytes
    filename: str = ""

    @property
    def text(self) -> str:
        return self.data.decode("utf-8")

    def pack(self) -> bytes:
        name = self.filename.encode("utf-8")[:255]
        body = struct.pack(">BBB", VERSION, self.kind, len(name)) + name + self.data
        return zlib.compress(body, 9)

    @classmethod
    def unpack(cls, blob: bytes) -> "Payload":
        try:
            body = zlib.decompress(blob)
            ver, kind, nlen = struct.unpack(">BBB", body[:3])
        except (zlib.error, struct.error) as exc:
            raise StegoError("corrupted payload") from exc
        if ver != VERSION:
            raise StegoError(f"unsupported payload version {ver}")
        return cls(kind, body[3 + nlen:], body[3:3 + nlen].decode("utf-8", "replace"))

    @classmethod
    def from_text(cls, text: str) -> "Payload":
        return cls(KIND_TEXT, text.encode("utf-8"))

    @classmethod
    def from_file(cls, name: str, data: bytes) -> "Payload":
        return cls(KIND_FILE, data, os.path.basename(name))


# --------------------------------------------------------------------------- keys
def _scrypt(password: str, salt: bytes, n: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(password.encode("utf-8"))


@dataclass
class Keys:
    locator: bytes          # decides WHERE bits go (needed before the random salt is known)

    @classmethod
    def from_password(cls, password: str, n: int = SCRYPT_N) -> "Keys":
        if not password:
            raise StegoError("a password is required")
        return cls(_scrypt(password, LOCATOR_SALT, n))

    def feistel_keys(self, rounds: int = 6) -> np.ndarray:
        return np.array([int.from_bytes(hashlib.sha256(self.locator + bytes([i])).digest()[:8], "big")
                         for i in range(rounds)], dtype=np.uint64)

    def length_mask(self) -> int:
        return int.from_bytes(hashlib.sha256(self.locator + b"len").digest()[:4], "big")


# --------------------------------------------------------------------------- encryption
def seal(payload: Payload, password: str, keys: Keys, n: int = SCRYPT_N) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    ct = AESGCM(_scrypt(password, salt, n)).encrypt(nonce, payload.pack(), b"StegoVault/v2")
    return salt + nonce + struct.pack(">I", len(ct) ^ keys.length_mask()) + ct


def parse_length(header: bytes, keys: Keys) -> int:
    return struct.unpack(">I", header[SALT_LEN + NONCE_LEN:HEADER_BYTES])[0] ^ keys.length_mask()


def open_sealed(stream: bytes, password: str, n: int = SCRYPT_N) -> Payload:
    salt, nonce = stream[:SALT_LEN], stream[SALT_LEN:SALT_LEN + NONCE_LEN]
    try:
        plain = AESGCM(_scrypt(password, salt, n)).decrypt(nonce, stream[HEADER_BYTES:], b"StegoVault/v2")
    except InvalidTag as exc:
        raise WrongPasswordOrNoData("wrong password, or this file has no StegoVault data") from exc
    return Payload.unpack(plain)


# --------------------------------------------------------------------------- keyed permutation
_C1, _C2 = np.uint64(0xBF58476D1CE4E5B9), np.uint64(0x94D049BB133111EB)


def _mix(x: np.ndarray, k: np.uint64) -> np.ndarray:
    z = x + k
    z = (z ^ (z >> np.uint64(30))) * _C1
    z = (z ^ (z >> np.uint64(27))) * _C2
    return z ^ (z >> np.uint64(31))


def scatter_positions(start: int, count: int, domain: int, fkeys: np.ndarray) -> np.ndarray:
    """Positions[start:start+count] of a keyed pseudo-random permutation of range(domain).

    A balanced Feistel network over the next even power of two, with cycle-walking
    for values outside the domain. Any prefix can be computed independently, so
    the header can be read before the payload length is known, and memory is
    O(count) instead of O(domain) (a 24-MP photo has 72 M slots).
    """
    if start + count > domain:
        raise CapacityError("not enough capacity")
    bits = max(2, int(domain - 1).bit_length())
    bits += bits % 2
    half = np.uint64(bits // 2)
    mask = np.uint64((1 << (bits // 2)) - 1)
    dom = np.uint64(domain)

    def perm(x: np.ndarray) -> np.ndarray:
        L, R = x >> half, x & mask
        with np.errstate(over="ignore"):
            for k in fkeys:
                L, R = R, L ^ (_mix(R, k) & mask)
        return (L << half) | R

    x = np.arange(start, start + count, dtype=np.uint64)
    y = perm(x)
    bad = y >= dom
    while bad.any():
        y[bad] = perm(y[bad])
        bad = y >= dom
    return y.astype(np.int64)


# --------------------------------------------------------------------------- bit I/O on a flat carrier array
def bytes_to_bits(b: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(b, dtype=np.uint8))


def bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits.astype(np.uint8)).tobytes()


def embed_bits(flat: np.ndarray, positions: np.ndarray, bits: np.ndarray, lo: int, hi: int) -> int:
    """LSB matching (±1). Returns how many samples actually changed (~50% of bits)."""
    vals = flat[positions].astype(np.int64)
    need = (vals & 1) != bits
    idx = np.nonzero(need)[0]
    step = np.where(np.frombuffer(os.urandom(len(idx)), dtype=np.uint8) & 1, 1, -1)
    v = vals[idx]
    step = np.where(v <= lo, 1, np.where(v >= hi, -1, step))
    vals[idx] = v + step
    flat[positions] = vals.astype(flat.dtype)
    return int(len(idx))


def extract_bits(flat: np.ndarray, positions: np.ndarray) -> np.ndarray:
    return (flat[positions].astype(np.int64) & 1).astype(np.uint8)


def hide_in_array(flat: np.ndarray, payload: Payload, password: str, lo: int, hi: int,
                  n: int = SCRYPT_N) -> dict:
    """Embed into a 1-D carrier array in place. Returns statistics."""
    keys = Keys.from_password(password, n)
    stream = seal(payload, password, keys, n)
    nbits = len(stream) * 8
    if nbits > flat.size:
        raise CapacityError(f"payload needs {len(stream):,} bytes but the cover holds only {flat.size // 8:,} bytes")
    pos = scatter_positions(0, nbits, flat.size, keys.feistel_keys())
    changed = embed_bits(flat, pos, bytes_to_bits(stream), lo, hi)
    return {"payload_bytes": len(payload.data), "stored_bytes": len(stream), "capacity_bytes": flat.size // 8,
            "usage_pct": round(100 * nbits / flat.size, 3), "samples_changed": changed,
            "samples_changed_pct": round(100 * changed / flat.size, 4)}


def reveal_from_array(flat: np.ndarray, password: str, n: int = SCRYPT_N) -> Payload:
    keys = Keys.from_password(password, n)
    fk = keys.feistel_keys()
    hbits = HEADER_BYTES * 8
    if flat.size < hbits:
        raise WrongPasswordOrNoData("carrier too small")
    header = bits_to_bytes(extract_bits(flat, scatter_positions(0, hbits, flat.size, fk)))
    ct_len = parse_length(header, keys)
    if ct_len < TAG_LEN or hbits + ct_len * 8 > flat.size:
        raise WrongPasswordOrNoData("wrong password, or this file has no StegoVault data")
    body = bits_to_bytes(extract_bits(flat, scatter_positions(hbits, ct_len * 8, flat.size, fk)))
    return open_sealed(header + body, password, n)


def capacity_bytes(n_slots: int) -> int:
    """Max secret size (before compression) that fits: slots/8 minus header, tag and payload framing."""
    return max(0, n_slots // 8 - HEADER_BYTES - TAG_LEN - 3 - 255 - 16)
