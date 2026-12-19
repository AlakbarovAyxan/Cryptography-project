"""Draft-09 subtree inclusion and consistency proof tests."""

import hashlib

import pytest

from mtc_lab.ca.subtrees import (
    Subtree,
    SubtreeConsistencyProof,
    create_subtree,
    generate_subtree_consistency_proof,
    generate_subtree_inclusion_proof,
    is_valid_subtree_range,
    verify_subtree_consistency_proof,
    verify_subtree_inclusion_proof,
)
from mtc_lab.merkle import MerkleTree

ORIGIN = b"oid/1.3.6.1.4.1.32473.100.0.1"


def entries(size: int) -> list[bytes]:
    return [f"entry-{index}".encode() for index in range(size)]


def test_subtree_validity_alignment_and_empty_boundaries() -> None:
    assert is_valid_subtree_range(0, 0, 0)
    assert is_valid_subtree_range(9, 9, 14)
    assert is_valid_subtree_range(0, 13, 14)
    assert is_valid_subtree_range(8, 13, 14)
    assert is_valid_subtree_range(4, 8, 14)
    assert not is_valid_subtree_range(1, 5, 14)
    assert not is_valid_subtree_range(0, 15, 14)
    assert not is_valid_subtree_range(5, 4, 14)
    assert not is_valid_subtree_range(True, 1, 2)


def test_subtree_model_rejects_malformed_metadata_and_hashes() -> None:
    with pytest.raises(ValueError):
        Subtree(ORIGIN, 1, 5, 14, hashlib.sha256(b"x").digest())
    with pytest.raises(ValueError):
        Subtree(ORIGIN, 0, 15, 14, hashlib.sha256(b"x").digest())
    with pytest.raises(ValueError):
        Subtree(ORIGIN, 0, 1, 14, b"short")
    with pytest.raises(ValueError):
        Subtree(b"", 0, 0, 0, hashlib.sha256(b"").digest())


def test_empty_and_non_power_of_two_subtree_hashes_use_existing_merkle_tree() -> None:
    values = entries(14)
    empty = create_subtree(values, ORIGIN, 5, 5)
    tail = create_subtree(values, ORIGIN, 8, 13)
    full = create_subtree(values, ORIGIN, 0, 14)
    assert empty.subtree_hash == MerkleTree().root_hash
    assert tail.subtree_hash == MerkleTree(values[8:13]).root_hash
    assert full.subtree_hash == MerkleTree(values).root_hash


def test_inclusion_proofs_cover_every_leaf_in_valid_subtrees() -> None:
    for size in range(1, 25):
        values = entries(size)
        for start in range(size + 1):
            for end in range(start, size + 1):
                if start == end or not is_valid_subtree_range(start, end, size):
                    continue
                subtree = create_subtree(values, ORIGIN, start, end)
                for index in range(start, end):
                    proof = generate_subtree_inclusion_proof(values, subtree, index)
                    assert verify_subtree_inclusion_proof(values[index], proof, subtree)


def test_inclusion_proof_rejects_altered_hash_ranges_indexes_and_paths() -> None:
    values = entries(14)
    subtree = create_subtree(values, ORIGIN, 8, 13)
    proof = generate_subtree_inclusion_proof(values, subtree, 10)
    assert verify_subtree_inclusion_proof(values[10], proof, subtree)
    assert not verify_subtree_inclusion_proof(b"altered", proof, subtree)

    altered_hash = bytes([subtree.subtree_hash[0] ^ 1]) + subtree.subtree_hash[1:]
    altered_subtree = Subtree(ORIGIN, 8, 13, 14, altered_hash)
    assert not verify_subtree_inclusion_proof(values[10], proof, altered_subtree)
    assert not verify_subtree_inclusion_proof(
        values[10],
        type(proof)(ORIGIN, 4, 9, 14, 6, proof.inclusion_path),
        subtree,
    )
    assert not verify_subtree_inclusion_proof(
        values[10],
        type(proof)(ORIGIN, 8, 13, 14, 7, proof.inclusion_path),
        subtree,
    )
    assert not verify_subtree_inclusion_proof(
        values[10],
        type(proof)(ORIGIN, 8, 13, 14, 10, proof.inclusion_path[:-1]),
        subtree,
    )
    assert not verify_subtree_inclusion_proof(
        values[10],
        type(proof)(ORIGIN, 8, 13, 14, 10, (*proof.inclusion_path, b"x" * 32)),
        subtree,
    )
    with pytest.raises(IndexError):
        generate_subtree_inclusion_proof(values, subtree, 13)


def test_consistency_proofs_match_draft_algorithm_for_all_ranges() -> None:
    for size in range(0, 33):
        values = entries(size)
        for start in range(size + 1):
            for end in range(start, size + 1):
                if not is_valid_subtree_range(start, end, size):
                    continue
                subtree = create_subtree(values, ORIGIN, start, end)
                proof = generate_subtree_consistency_proof(values, subtree)
                root = MerkleTree(values).root_hash
                assert verify_subtree_consistency_proof(subtree, proof, root, size)


def test_consistency_proof_supports_old_subtree_into_larger_non_power_of_two_tree() -> None:
    previous_values = entries(8)
    current_values = entries(14)
    old_subtree = create_subtree(previous_values, ORIGIN, 4, 8)
    proof = generate_subtree_consistency_proof(current_values, old_subtree)
    assert len(proof.consistency_path) == 2
    assert verify_subtree_consistency_proof(
        old_subtree, proof, MerkleTree(current_values).root_hash, len(current_values)
    )


def test_empty_consistency_proof_is_vacuously_valid_only_for_empty_hash_and_path() -> None:
    values = entries(5)
    empty_subtree = create_subtree(values, ORIGIN, 3, 3)
    proof = generate_subtree_consistency_proof(values, empty_subtree)
    assert proof.consistency_path == ()
    assert verify_subtree_consistency_proof(
        empty_subtree, proof, MerkleTree(values).root_hash, len(values)
    )
    malformed = SubtreeConsistencyProof(ORIGIN, 3, 3, 5, (hashlib.sha256(b"x").digest(),))
    assert not verify_subtree_consistency_proof(
        empty_subtree, malformed, MerkleTree(values).root_hash, len(values)
    )


def test_consistency_proofs_reject_hash_tampering_missing_extra_nodes_and_ranges() -> None:
    values = entries(14)
    subtree = create_subtree(values, ORIGIN, 8, 13)
    proof = generate_subtree_consistency_proof(values, subtree)
    root = MerkleTree(values).root_hash
    assert verify_subtree_consistency_proof(subtree, proof, root, 14)
    changed = bytes([proof.consistency_path[0][0] ^ 1]) + proof.consistency_path[0][1:]
    changed_proof = SubtreeConsistencyProof(
        ORIGIN, 8, 13, 14, (changed, *proof.consistency_path[1:])
    )
    assert not verify_subtree_consistency_proof(subtree, changed_proof, root, 14)
    assert not verify_subtree_consistency_proof(
        subtree,
        SubtreeConsistencyProof(ORIGIN, 8, 13, 14, proof.consistency_path[:-1]),
        root,
        14,
    )
    assert not verify_subtree_consistency_proof(
        subtree,
        SubtreeConsistencyProof(ORIGIN, 8, 13, 14, (*proof.consistency_path, b"x" * 32)),
        root,
        14,
    )
    assert not verify_subtree_consistency_proof(subtree, proof, b"wrong", 14)
    assert not verify_subtree_consistency_proof(subtree, proof, root, 13)
    assert not verify_subtree_consistency_proof(
        subtree,
        SubtreeConsistencyProof(b"another log", 8, 13, 14, proof.consistency_path),
        root,
        14,
    )
    assert not verify_subtree_consistency_proof(subtree, object(), root, 14)  # type: ignore[arg-type]


def test_generator_rejects_subtree_hash_mismatch() -> None:
    values = entries(8)
    subtree = create_subtree(values, ORIGIN, 0, 4)
    other = entries(8)
    other[2] = b"changed"
    with pytest.raises(ValueError, match="does not match"):
        generate_subtree_consistency_proof(other, subtree)
