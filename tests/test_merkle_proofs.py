"""Tests for RFC 9162 inclusion proof generation and verification."""

import hashlib

import pytest

from mtc_lab.merkle import InclusionProof, MerkleTree, verify_inclusion_proof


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


def test_every_leaf_proof_verifies_for_tree_sizes_one_through_64() -> None:
    for size in range(1, 65):
        entries = [f"entry-{index}".encode() for index in range(size)]
        tree = MerkleTree(entries)
        expected_root = reference_mth(entries)
        assert tree.root_hash == expected_root
        for index, entry in enumerate(entries):
            proof = tree.inclusion_proof(index)
            assert proof.leaf_index == index
            assert proof.tree_size == size
            assert verify_inclusion_proof(entry, proof, expected_root)


def test_single_leaf_has_an_empty_inclusion_path() -> None:
    tree = MerkleTree([b"only"])
    proof = tree.inclusion_proof(0)
    assert proof.inclusion_path == ()
    assert verify_inclusion_proof(b"only", proof, tree.root_hash)


@pytest.mark.parametrize("size", [3, 5, 7, 8, 9, 17])
def test_first_middle_and_last_leaf_proofs(size: int) -> None:
    entries = [f"leaf-{index}".encode() for index in range(size)]
    tree = MerkleTree(entries)
    for index in sorted({0, size // 2, size - 1}):
        assert verify_inclusion_proof(entries[index], tree.inclusion_proof(index), tree.root_hash)


def test_altered_leaf_is_rejected() -> None:
    tree = MerkleTree([b"a", b"b", b"c", b"d", b"e"])
    assert not verify_inclusion_proof(b"altered", tree.inclusion_proof(2), tree.root_hash)


def test_altered_proof_node_is_rejected() -> None:
    tree = MerkleTree([b"a", b"b", b"c", b"d", b"e"])
    proof = tree.inclusion_proof(2)
    changed_node = bytes([proof.inclusion_path[0][0] ^ 1]) + proof.inclusion_path[0][1:]
    changed_proof = InclusionProof(
        proof.leaf_index, proof.tree_size, (changed_node, *proof.inclusion_path[1:])
    )
    assert not verify_inclusion_proof(b"c", changed_proof, tree.root_hash)


def test_incorrect_expected_root_is_rejected() -> None:
    tree = MerkleTree([b"a", b"b", b"c"])
    wrong_root = hashlib.sha256(b"wrong root").digest()
    assert not verify_inclusion_proof(b"a", tree.inclusion_proof(0), wrong_root)


def test_truncated_and_extra_paths_are_rejected() -> None:
    tree = MerkleTree([f"leaf-{index}".encode() for index in range(8)])
    proof = tree.inclusion_proof(3)
    assert len(proof.inclusion_path) == 3
    assert not verify_inclusion_proof(
        b"leaf-3", InclusionProof(3, 8, proof.inclusion_path[:-1]), tree.root_hash
    )
    assert not verify_inclusion_proof(
        b"leaf-3",
        InclusionProof(3, 8, (*proof.inclusion_path, hashlib.sha256(b"extra").digest())),
        tree.root_hash,
    )


@pytest.mark.parametrize(
    ("leaf_index", "tree_size"),
    [(-1, 1), (0, 0), (1, 1), (True, 1), (0, True), (0, -1)],
)
def test_invalid_proof_indexes_and_sizes_are_rejected(
    leaf_index: object, tree_size: object
) -> None:
    proof = InclusionProof(leaf_index, tree_size, ())  # type: ignore[arg-type]
    assert not verify_inclusion_proof(b"leaf", proof, hashlib.sha256(b"root").digest())


def test_malformed_hashes_and_non_proof_input_are_rejected() -> None:
    root = hashlib.sha256(b"root").digest()
    malformed = InclusionProof(0, 2, (b"short",))
    assert not verify_inclusion_proof(b"leaf", malformed, root)
    assert not verify_inclusion_proof(b"leaf", InclusionProof(0, 1, ()), b"short")
    assert not verify_inclusion_proof("leaf", InclusionProof(0, 1, ()), root)  # type: ignore[arg-type]
    assert not verify_inclusion_proof(b"leaf", object(), root)  # type: ignore[arg-type]


def test_proof_path_is_immutable() -> None:
    path = [hashlib.sha256(b"sibling").digest()]
    proof = InclusionProof(0, 2, path)  # type: ignore[arg-type]
    path.clear()
    assert len(proof.inclusion_path) == 1
    with pytest.raises((AttributeError, TypeError)):
        proof.leaf_index = 1  # type: ignore[misc]


def test_proof_generation_rejects_out_of_range_indexes() -> None:
    tree = MerkleTree([b"leaf"])
    with pytest.raises(IndexError):
        tree.inclusion_proof(1)
    with pytest.raises(IndexError):
        tree.inclusion_proof(-1)
    with pytest.raises(TypeError):
        tree.inclusion_proof(False)
