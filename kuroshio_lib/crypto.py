"""Pure-Python stdlib cryptography helpers (RFC 7748 X25519 Reality keypairs, UUIDv4, tokens)."""

import base64
import os
import secrets
import string
import uuid
from typing import Tuple

# Curve25519 prime p = 2^255 - 19 and Montgomery constant a24 = (486662 - 2) / 4 = 121665
_P = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x2: int, x3: int) -> Tuple[int, int]:
    dummy = -swap & (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519_scalar_mult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 Section 5 X25519 Montgomery ladder (zero external dependencies)."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 inputs must be exactly 32 bytes")

    k_arr = bytearray(scalar_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")

    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little") % _P

    x1 = u
    x2 = 1
    z2 = 0
    x3 = u
    z3 = 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = pow(da + cb, 2, _P)
        z3 = (x1 * pow(da - cb, 2, _P)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * (aa + _A24 * e)) % _P

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def x25519_public_from_private(priv_bytes: bytes) -> bytes:
    """Derive 32-byte X25519 public key from 32-byte private key (basepoint u=9)."""
    basepoint = bytes([9]) + bytes(31)
    return x25519_scalar_mult(priv_bytes, basepoint)


def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def generate_reality_keypair() -> Tuple[str, str]:
    """Generate a sing-box / Xray REALITY compatible (private_key, public_key) pair."""
    priv = bytearray(os.urandom(32))
    priv[0] &= 248
    priv[31] &= 127
    priv[31] |= 64
    priv_bytes = bytes(priv)
    pub_bytes = x25519_public_from_private(priv_bytes)
    return b64url_nopad(priv_bytes), b64url_nopad(pub_bytes)


def gen_uuid4() -> str:
    return str(uuid.uuid4())


def gen_hex(num_bytes: int) -> str:
    return secrets.token_hex(num_bytes)


def gen_alnum_secret(length: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))
