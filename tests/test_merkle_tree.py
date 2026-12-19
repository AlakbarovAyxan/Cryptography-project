"""Tests for RFC 9162 tree roots and entry handling."""

import hashlib

import pytest

from mtc_lab.merkle import MerkleTree


def reference_mth(entries: list[bytes]) -> bytes:
    """Independent recursive RFC definition using hashlib directly."""
    if not entries:
        return hashlib.sha256(b"").digest()
    if len(entries) == 1:
        return hashlib.sha256(b"\x00" + entries[0]).digest()
    split = 1 << ((len(entries) - 1).bit_length() - 1)
    left = reference_mth(entries[:split])
    right = reference_mth(entries[split:])
    return hashlib.sha256(b"\x01" + left + right).digest()


@pytest.mark.parametrize("size", [0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 15, 16, 17, 31, 32, 33, 63, 64])
def test_roots_match_independent_rfc_definition(size: int) -> None:
    entries = [f"entry-{index}".encode() for index in range(size)]
    tree = MerkleTree(entries)
    assert tree.root_hash == reference_mth(entries)
    assert tree.size == size
    assert len(tree) == size


def test_empty_and_single_entry_roots() -> None:
    assert MerkleTree().root_hash == hashlib.sha256(b"").digest()
    entry = b"only leaf"
    assert MerkleTree([entry]).root_hash == hashlib.sha256(b"\x00" + entry).digest()


def test_appending_entries_updates_root_and_size() -> None:
    tree = MerkleTree([b"first"])
    original_root = tree.root_hash
    tree.append(b"second")
    assert len(tree) == 2
    assert tree.root_hash != original_root
    assert tree.root_hash == reference_mth([b"first", b"second"])


def test_duplicate_entries_at_distinct_indexes_are_supported() -> None:
    tree = MerkleTree([b"same", b"same", b"other"])
    assert tree.get_leaf(0) == tree.get_leaf(1) == b"same"
    assert tree.inclusion_proof(0).leaf_index == 0
    assert tree.inclusion_proof(1).leaf_index == 1
    assert tree.root_hash == reference_mth([b"same", b"same", b"other"])


@pytest.mark.parametrize("entries", [["text"], [b"bytes", 7], [bytearray(b"x")], [None]])
def test_constructor_rejects_non_bytes_entries(entries: list[object]) -> None:
    with pytest.raises(TypeError, match="entries must be bytes"):
        MerkleTree(entries)  # type: ignore[arg-type]


def test_append_rejects_non_bytes_entries() -> None:
    tree = MerkleTree()
    with pytest.raises(TypeError, match="entries must be bytes"):
        tree.append("not bytes")  # type: ignore[arg-type]
    assert len(tree) == 0


def test_get_leaf_validates_indexes() -> None:
    tree = MerkleTree([b"leaf"])
    assert tree.get_leaf(0) == b"leaf"
    with pytest.raises(IndexError):
        tree.get_leaf(1)
    with pytest.raises(IndexError):
        tree.get_leaf(-1)
    with pytest.raises(TypeError):
        tree.get_leaf(True)
