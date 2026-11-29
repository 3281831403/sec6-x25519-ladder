"""Regression tests pinning the X25519 contract and cross-machine invariants."""

from __future__ import annotations

import os

import pytest

from x19ladder import agree, check_public_key, clamp, x25519, x25519_base

PRIME = 2 ** 255 - 19
# Canonical low-order u-coordinates whose scalar product is all zero for any
# clamped scalar (RFC 7748 section 7.1 / order-divides-eight torsion points).
LOW_ORDER_ZERO = [
    0,
    1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
]

SCALAR_A = bytes.fromhex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
)
SCALAR_B = bytes.fromhex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
)
SCALAR_1 = bytes.fromhex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
)
U_1 = bytes.fromhex(
    "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
)


def test_clamp_bit_rules() -> None:
    clamped = clamp(bytes([0xFF] * 32))
    assert clamped[0] == 0xF8  # low byte &= 248
    assert clamped[31] == 0x7F  # high byte &= 127 then |= 64
    zero_clamped = clamp(bytes(32))
    assert zero_clamped[0] == 0
    assert zero_clamped[31] == 64  # bit 6 forced on even for an all-zero scalar


def test_clamp_rejects_bad_length_and_type() -> None:
    with pytest.raises(ValueError, match="invalid x25519 input"):
        clamp(bytes(31))
    with pytest.raises(ValueError, match="invalid x25519 input"):
        clamp(bytes(33))
    with pytest.raises(ValueError, match="invalid x25519 input"):
        clamp("not bytes")  # type: ignore[arg-type]


def test_base_point_is_u9_not_u8() -> None:
    u9 = (9).to_bytes(32, "little")
    u8 = (8).to_bytes(32, "little")
    assert x25519_base(SCALAR_A) == x25519(SCALAR_A, u9)
    assert x25519_base(SCALAR_A) != x25519(SCALAR_A, u8)


def test_scalar_length_never_silently_padded_or_truncated() -> None:
    with pytest.raises(ValueError, match="invalid x25519 input"):
        x25519(SCALAR_A[:31], U_1)
    with pytest.raises(ValueError, match="invalid x25519 input"):
        x25519(SCALAR_A + b"\x00", U_1)


def test_u_coordinate_length_never_silently_padded_or_truncated() -> None:
    with pytest.raises(ValueError, match="invalid public key"):
        x25519(SCALAR_A, U_1[:31])
    with pytest.raises(ValueError, match="invalid public key"):
        x25519(SCALAR_A, U_1 + b"\x00")


def test_high_bit_of_u_is_ignored() -> None:
    u = os.urandom(32)
    flipped = u[:31] + bytes([u[31] ^ 0x80])
    assert x25519(SCALAR_A, u) == x25519(SCALAR_A, flipped)


def test_determinism_and_dh_symmetry() -> None:
    public_a = x25519_base(SCALAR_A)
    public_b = x25519_base(SCALAR_B)
    # Same inputs always give the same shared secret.
    assert agree(SCALAR_A, public_b) == agree(SCALAR_A, public_b)
    # Swapping the two private keys keeps the negotiated secret identical.
    assert agree(SCALAR_A, public_b) == agree(SCALAR_B, public_a)


def test_check_public_key_canonicality_edges() -> None:
    assert check_public_key((PRIME - 1).to_bytes(32, "little")) is True
    assert check_public_key(PRIME.to_bytes(32, "little")) is False
    assert check_public_key(bytes([0xFF] * 32)) is False
    # Top bit set but underlying value small: canonical once the bit is masked.
    top_bit_set = (123).to_bytes(32, "little")[:31] + bytes([0x80])
    assert check_public_key(top_bit_set) is True
    assert check_public_key(bytearray(32)) is False


@pytest.mark.parametrize("value", LOW_ORDER_ZERO)
def test_zero_producing_low_order_key_rejected_by_agree(value: int) -> None:
    peer = value.to_bytes(32, "little")
    # The ladder itself deterministically produces all zero.
    assert x25519(SCALAR_A, peer) == bytes(32)
    with pytest.raises(ValueError, match="invalid public key"):
        agree(SCALAR_A, peer)


def test_agree_error_messages_are_contract_exact() -> None:
    with pytest.raises(ValueError) as excinfo:
        agree(SCALAR_A[:31], x25519_base(SCALAR_B))
    assert str(excinfo.value) == "invalid x25519 input"
    with pytest.raises(ValueError) as excinfo:
        agree(SCALAR_A, bytes(32))
    assert str(excinfo.value) == "invalid public key"
    with pytest.raises(ValueError) as excinfo:
        agree(SCALAR_A, bytes(33))
    assert str(excinfo.value) == "invalid public key"


def test_agree_never_returns_all_zero() -> None:
    # u = 1 is canonical, passes a pure range check, but yields a zero secret.
    peer = (1).to_bytes(32, "little")
    assert check_public_key(peer) is True
    with pytest.raises(ValueError, match="invalid public key"):
        agree(SCALAR_A, peer)


def test_non_canonical_u_above_prime_is_rejected() -> None:
    peer = (PRIME + 1).to_bytes(32, "little")
    assert check_public_key(peer) is False
    with pytest.raises(ValueError, match="invalid public key"):
        agree(SCALAR_A, peer)
