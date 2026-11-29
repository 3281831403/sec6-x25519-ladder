"""X25519 scalar multiplication with strict input and output validation.

Scalars are clamped before use, the high bit of the u-coordinate is masked,
public keys must be canonical and non-zero, and an all-zero shared secret is
rejected instead of returned.
"""

from __future__ import annotations

_PRIME = 2 ** 255 - 19
_A24 = 121665
_SCALAR_LEN = 32
_ERROR_INPUT = "invalid x25519 input"
_ERROR_PUBLIC = "invalid public key"
_MASK255 = (1 << 255) - 1
_ZERO_SECRET = bytes(_SCALAR_LEN)


def _is_bytes(value):
    return isinstance(value, (bytes, bytearray))


def clamp(scalar):
    """Clamp a scalar exactly as X25519 prescribes.

    The three least significant bits of the first byte are cleared and the
    scalar is forced into [2^254, 2^255) via the final byte.
    """
    if not _is_bytes(scalar) or len(scalar) != _SCALAR_LEN:
        raise ValueError(_ERROR_INPUT)
    raw = bytearray(bytes(scalar))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return bytes(raw)


def _decode_u(raw):
    """Decode a 32-byte little-endian u-coordinate, ignoring its high bit."""
    return int.from_bytes(raw, "little") & _MASK255


def _encode_field(value):
    return int(value % _PRIME).to_bytes(32, "little")


def _conditional_swap(swap, a, b):
    """Branch-free constant-time conditional swap of two field elements.

    ``swap`` is always 0 or 1; the mask is derived without branching on the
    data so the exchange is selection-independent in execution.
    """
    mask = -swap
    diff = (a - b) & mask
    return a - diff, b + diff


def _ladder(scalar_int, x1):
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for bit_index in range(254, -1, -1):
        bit = (scalar_int >> bit_index) & 1
        swap ^= bit
        x2, x3 = _conditional_swap(swap, x2, x3)
        z2, z3 = _conditional_swap(swap, z2, z3)
        swap = bit
        a = (x2 + z2) % _PRIME
        aa = a * a % _PRIME
        b = (x2 - z2) % _PRIME
        bb = b * b % _PRIME
        e = (aa - bb) % _PRIME
        c = (x3 + z3) % _PRIME
        d = (x3 - z3) % _PRIME
        da = d * a % _PRIME
        cb = c * b % _PRIME
        x3 = (da + cb) % _PRIME
        x3 = x3 * x3 % _PRIME
        z3 = (da - cb) % _PRIME
        z3 = x1 * (z3 * z3 % _PRIME) % _PRIME
        x2 = aa * bb % _PRIME
        z2 = e * (aa + _A24 * e) % _PRIME
    x2, x3 = _conditional_swap(swap, x2, x3)
    z2, z3 = _conditional_swap(swap, z2, z3)
    # Fermat inverse: z2^(p-2) mod p, i.e. a square-and-multiply exponent.
    return x2 * pow(z2, _PRIME - 2, _PRIME) % _PRIME


def x25519(scalar, u_coordinate):
    """Multiply the u-coordinate by the clamped scalar.

    Both inputs must be exactly 32 bytes. Truncation and zero-padding are
    never performed: malformed lengths raise instead.
    """
    if not _is_bytes(scalar) or len(scalar) != _SCALAR_LEN:
        raise ValueError(_ERROR_INPUT)
    if not _is_bytes(u_coordinate) or len(u_coordinate) != _SCALAR_LEN:
        raise ValueError(_ERROR_PUBLIC)
    scalar = bytes(scalar)
    u_coordinate = bytes(u_coordinate)
    clamped = clamp(scalar)
    scalar_int = int.from_bytes(clamped, "little")
    x1 = _decode_u(u_coordinate) % _PRIME
    return _encode_field(_ladder(scalar_int, x1))


def x25519_base(scalar):
    """Multiply the Curve25519 base point u = 9 by the clamped scalar."""
    return x25519(scalar, (9).to_bytes(32, "little"))


def check_public_key(u_coordinate):
    """Return True only for a canonical, non-zero public u-coordinate.

    The encoding must be exactly 32 bytes, the high bit is ignored, and the
    decoded integer must be strictly below the field prime and non-zero.
    """
    if not _is_bytes(u_coordinate) or len(u_coordinate) != _SCALAR_LEN:
        return False
    value = _decode_u(u_coordinate)
    return 0 < value < _PRIME


def agree(private_key, peer_public):
    """Return the shared secret or raise for a bad key pair.

    A malformed private key length raises ``invalid x25519 input``; a
    non-canonical, low-order or all-zero-result peer key raises
    ``invalid public key``. An all-zero shared secret is never returned.
    """
    if not _is_bytes(private_key) or len(private_key) != _SCALAR_LEN:
        raise ValueError(_ERROR_INPUT)
    if not check_public_key(peer_public):
        raise ValueError(_ERROR_PUBLIC)
    shared = x25519(private_key, peer_public)
    if shared == _ZERO_SECRET:
        raise ValueError(_ERROR_PUBLIC)
    return shared
