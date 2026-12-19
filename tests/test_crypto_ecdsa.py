"""Behavioral and encoding tests for the ECDSA P-256 provider."""

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from mtc_lab.crypto import ECDSAP256Provider


def test_ecdsa_key_generation_signing_and_verification() -> None:
    provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    message = b"MTC Lab ECDSA provider test"
    signature = provider.sign(pair, message)
    assert provider.verify(pair.public_key, message, signature)
    assert provider.algorithm_name == "ECDSA-P256-SHA256"
    assert provider.signature_encoding.startswith("DER")
    assert provider.signature_size_bytes is None
    # The returned signature must be parseable ASN.1 DER (r, s).
    r, s = decode_dss_signature(signature)
    assert r > 0 and s > 0


def test_ecdsa_rejects_modified_message_signature_and_wrong_public_key() -> None:
    provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    other = provider.generate_key_pair()
    message = b"original message"
    signature = provider.sign(pair, message)
    changed_signature = bytes([signature[0] ^ 1]) + signature[1:]
    assert not provider.verify(pair.public_key, b"modified message", signature)
    assert not provider.verify(pair.public_key, message, changed_signature)
    assert not provider.verify(other.public_key, message, signature)


def test_ecdsa_public_key_der_serialization_round_trip() -> None:
    provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    encoded = provider.serialize_public_key(pair.public_key)
    loaded = provider.load_public_key(encoded)
    signature = provider.sign(pair, b"round trip")
    assert encoded.startswith(b"\x30")
    assert provider.measure_public_key_size(pair.public_key) == len(encoded) == 91
    assert provider.verify(loaded, b"round trip", signature)


def test_ecdsa_malformed_public_keys_and_signatures_fail_safely() -> None:
    provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    with pytest.raises(ValueError, match="malformed"):
        provider.load_public_key(b"not a DER key")
    assert not provider.verify(object(), b"message", b"signature")
    assert not provider.verify(pair.public_key, b"message", b"malformed")
    assert not provider.verify(pair.public_key, "message", b"signature")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        provider.load_public_key("not bytes")  # type: ignore[arg-type]


def test_ecdsa_reports_actual_encoded_sizes_and_hides_private_key_material() -> None:
    provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    signature = provider.sign(pair, b"measure me")
    assert provider.measure_public_key_size(pair.public_key) == provider.public_key_size_bytes
    assert 68 <= provider.measure_signature_size(signature) <= 72
    assert "private" not in repr(pair).lower()
    with pytest.raises(TypeError):
        provider.measure_signature_size("signature")  # type: ignore[arg-type]


def test_ecdsa_sign_rejects_foreign_key_pairs_and_non_bytes_messages() -> None:
    provider = ECDSAP256Provider()
    other_provider = ECDSAP256Provider()
    pair = provider.generate_key_pair()
    with pytest.raises(ValueError, match="not generated"):
        other_provider.sign(pair, b"message")
    with pytest.raises(TypeError, match="message"):
        provider.sign(pair, "message")  # type: ignore[arg-type]
