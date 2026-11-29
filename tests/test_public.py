"""Public contract tests for X25519 scalar multiplication."""

from __future__ import annotations

import pytest

from x19ladder import agree, check_public_key, clamp, x25519, x25519_base

SCALAR_A = bytes.fromhex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
)
PUBLIC_A = bytes.fromhex(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
)
SCALAR_1 = bytes.fromhex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
)
U_1 = bytes.fromhex(
    "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
)


def test_public_scalar_mult_vector() -> None:
    assert x25519(SCALAR_1, U_1).hex() == (
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    )


def test_public_base_point_vector() -> None:
    assert x25519_base(SCALAR_A) == PUBLIC_A
    assert x25519_base(SCALAR_A) == x25519(SCALAR_A, (9).to_bytes(32, "little"))


def test_public_scalar_length_is_enforced() -> None:
    with pytest.raises(ValueError):
        x25519(SCALAR_A[:31], U_1)
    with pytest.raises(ValueError):
        x25519(SCALAR_A, U_1[:31])
    with pytest.raises(ValueError):
        x25519(SCALAR_A, U_1 + b"\x00")


def test_public_public_key_validity() -> None:
    assert check_public_key(PUBLIC_A) is True
    assert check_public_key(bytes(32)) is False
    assert check_public_key(bytes(31)) is False
    modulus = (2 ** 255 - 19).to_bytes(32, "little")
    assert check_public_key(modulus) is False


def test_public_low_order_public_key_is_rejected() -> None:
    with pytest.raises(ValueError) as excinfo:
        agree(SCALAR_A, bytes(32))
    assert str(excinfo.value) == "invalid public key"