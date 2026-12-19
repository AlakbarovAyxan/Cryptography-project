"""Behavioral and encoding tests for the standardized ML-DSA-44 provider."""

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from mtc_lab.crypto import MLDSA44Provider


def test_mldsa44_key_generation_signing_and_verification() -> None:
    provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    message = b"MTC Lab standardized ML-DSA-44 provider test"
    signature = provider.sign(pair, message)
    assert isinstance(pair.public_key, mldsa.MLDSA44PublicKey)
    assert provider.verify(pair.public_key, message, signature)
    assert provider.algorithm_name == "ML-DSA-44"
    assert len(signature) == 2420


def test_mldsa44_rejects_modified_message_signature_and_wrong_public_key() -> None:
    provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    other = provider.generate_key_pair()
    message = b"original message"
    signature = provider.sign(pair, message)
    changed_signature = bytes([signature[0] ^ 1]) + signature[1:]
    assert not provider.verify(pair.public_key, b"modified message", signature)
    assert not provider.verify(pair.public_key, message, changed_signature)
    assert not provider.verify(other.public_key, message, signature)


def test_mldsa44_public_key_der_serialization_round_trip() -> None:
    provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    encoded = provider.serialize_public_key(pair.public_key)
    loaded = provider.load_public_key(encoded)
    signature = provider.sign(pair, b"round trip")
    assert encoded.startswith(b"\x30")
    assert provider.measure_public_key_size(pair.public_key) == len(encoded) == 1334
    assert provider.verify(loaded, b"round trip", signature)


def test_mldsa44_malformed_public_keys_and_signatures_fail_safely() -> None:
    provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    with pytest.raises(ValueError, match="malformed"):
        provider.load_public_key(b"not a DER key")
    assert not provider.verify(object(), b"message", b"signature")
    assert not provider.verify(pair.public_key, b"message", b"short signature")
    assert not provider.verify(pair.public_key, "message", b"signature")  # type: ignore[arg-type]


def test_mldsa44_reports_standardized_encoded_sizes_and_hides_private_key() -> None:
    provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    signature = provider.sign(pair, b"measure me")
    assert provider.signature_size_bytes == provider.measure_signature_size(signature) == 2420
    assert (
        provider.public_key_size_bytes == provider.measure_public_key_size(pair.public_key) == 1334
    )
    assert "private" not in repr(pair).lower()


def test_mldsa44_sign_rejects_foreign_key_pairs_and_non_bytes_messages() -> None:
    provider = MLDSA44Provider()
    other_provider = MLDSA44Provider()
    pair = provider.generate_key_pair()
    with pytest.raises(ValueError, match="not generated"):
        other_provider.sign(pair, b"message")
    with pytest.raises(TypeError, match="message"):
        provider.sign(pair, "message")  # type: ignore[arg-type]
