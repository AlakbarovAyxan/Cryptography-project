"""Tests for the RFC 9162 SHA-256 hash functions."""

import hashlib

import pytest

from mtc_lab.merkle.hashing import hash_leaf, hash_node, sha256


def test_sha256_empty_input() -> None:
    assert sha256(b"") == hashlib.sha256(b"").digest()


def test_leaf_hash_uses_zero_prefix() -> None:
    entry = b"certificate entry"
    assert hash_leaf(entry) == hashlib.sha256(b"\x00" + entry).digest()


def test_node_hash_uses_one_prefix() -> None:
    left = hashlib.sha256(b"left").digest()
    right = hashlib.sha256(b"right").digest()
    assert hash_node(left, right) == hashlib.sha256(b"\x01" + left + right).digest()


def test_leaf_and_node_domains_are_separated() -> None:
    value = b"same input"
    leaf_digest = hash_leaf(value)
    node_digest = hash_node(hashlib.sha256(value).digest(), hashlib.sha256(b"").digest())
    assert leaf_digest != node_digest
    assert leaf_digest != hashlib.sha256(b"\x01" + value).digest()
    assert node_digest != hashlib.sha256(b"\x00" + value).digest()


@pytest.mark.parametrize("value", ["text", bytearray(b"mutable"), 42])
def test_hash_functions_reject_non_bytes(value: object) -> None:
    with pytest.raises(TypeError):
        sha256(value)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        hash_leaf(value)  # type: ignore[arg-type]


def test_hash_node_rejects_malformed_digest_lengths() -> None:
    with pytest.raises(ValueError):
        hash_node(b"short", b"also short")
