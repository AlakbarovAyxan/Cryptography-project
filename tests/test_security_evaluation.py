"""Focused adversarial checks for prototype evidence and Merkle verification.

Each test name states the security property and simulated failure. Passing tests
show rejection for these cases; they do not prove general system security.
"""

import json
from dataclasses import replace

import pytest

from mtc_lab.application import (
    MAX_UPLOAD_BYTES,
    allocate_landmark,
    create_demo_state,
    decode_standalone,
    issue_demo_certificate,
    make_landmark_evidence,
    verify_landmark_evidence,
)
from mtc_lab.ca import MTCLogEntry, MTCLogEntryType
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.client import StandaloneMTCBundle
from mtc_lab.merkle import MerkleTree, verify_inclusion_proof
from tests.test_standalone_bundle import scenario


def test_tampered_entry_hash_leaf_proof_and_checkpoint_fail_closed() -> None:
    bundle, verifier, _, _ = scenario()
    # Altering either the certificate-related bytes or its authenticated leaf
    # cannot retain the old inclusion path and signed root.
    for changed in (
        replace(
            bundle,
            entry_data=serialize_log_entry(MTCLogEntry(MTCLogEntryType.NULL_ENTRY)),
        ),
        replace(
            bundle,
            inclusion_proof=replace(
                bundle.inclusion_proof,
                inclusion_path=(b"x" * 32, *bundle.inclusion_proof.inclusion_path[1:]),
            ),
        ),
    ):
        with pytest.raises(ValueError):
            verifier.verify(changed)
    # Model validation rejects a checkpoint whose new root disagrees with its
    # CA and witness statements, before that value reaches the verifier.
    with pytest.raises(ValueError, match="does not describe"):
        replace(bundle.checkpoint, root_hash=b"x" * 32)


def test_modified_ca_and_witness_signatures_are_rejected() -> None:
    bundle, verifier, _, _ = scenario()
    for index in (0, 1):
        sigs = list(bundle.subtree_cosignatures)
        sig = sigs[index]
        sigs[index] = replace(sig, signature=bytes([sig.signature[0] ^ 1]) + sig.signature[1:])
        with pytest.raises(ValueError):
            verifier.verify(replace(bundle, subtree_cosignatures=tuple(sigs)))


@pytest.mark.parametrize("raw", [b"", b"{", b"null", b"[]", b"{}", b"{}\n"])
def test_malformed_noncanonical_or_empty_bundle_is_rejected(raw: bytes) -> None:
    bundle, _, _, _ = scenario()
    with pytest.raises((ValueError, TypeError)):
        StandaloneMTCBundle.from_bytes(raw)


def test_bundle_schema_rejects_bad_base64_and_unexpected_fields() -> None:
    bundle, _, _, _ = scenario()
    value = json.loads(bundle.to_bytes())
    value["entry_data"] = "%%%"
    with pytest.raises(ValueError):
        StandaloneMTCBundle.from_bytes(json.dumps(value).encode())
    value = json.loads(bundle.to_bytes())
    value["attacker_trusted_root"] = "00"
    with pytest.raises(ValueError, match="missing or unknown"):
        StandaloneMTCBundle.from_bytes(json.dumps(value).encode())


def test_merkle_small_tree_boundaries_and_wrong_size_index_or_sibling_reject() -> None:
    # The supported empty-tree root has no inclusion proof. For non-empty small
    # trees, every generated proof must verify and a sibling mutation must fail.
    assert MerkleTree().size == 0
    assert len(MerkleTree().root_hash) == 32
    for size in range(1, 9):
        tree = MerkleTree([f"leaf-{i}".encode() for i in range(size)])
        for index in range(size):
            proof = tree.inclusion_proof(index)
            assert verify_inclusion_proof(tree.get_leaf(index), proof, tree.root_hash)
            wrong_size = replace(proof, tree_size=0)
            wrong_index = replace(proof, leaf_index=size)
            assert not verify_inclusion_proof(tree.get_leaf(index), wrong_size, tree.root_hash)
            assert not verify_inclusion_proof(tree.get_leaf(index), wrong_index, tree.root_hash)
            if proof.inclusion_path:
                altered = replace(
                    proof,
                    inclusion_path=(b"z" * 32, *proof.inclusion_path[1:]),
                )
                assert not verify_inclusion_proof(tree.get_leaf(index), altered, tree.root_hash)


def test_bundle_verifier_binds_proof_size_to_signed_subtree() -> None:
    bundle, verifier, _, _ = scenario()
    # A generic Merkle root does not commit to a unique tree size. The protocol
    # verifier must therefore bind proof metadata to the authenticated subtree.
    proof = replace(bundle.inclusion_proof, tree_size=bundle.inclusion_proof.tree_size + 1)
    with pytest.raises(ValueError, match="range does not match"):
        verifier.verify(replace(bundle, inclusion_proof=proof))


def test_invalid_hash_lengths_and_signature_encoding_fail_closed() -> None:
    tree = MerkleTree([b"one", b"two"])
    proof = tree.inclusion_proof(0)
    assert not verify_inclusion_proof(b"one", proof, b"short")
    assert not verify_inclusion_proof(
        b"one", replace(proof, inclusion_path=(b"short",)), tree.root_hash
    )
    bundle, verifier, _, _ = scenario()
    sigs = list(bundle.subtree_cosignatures)
    sigs[0] = replace(sigs[0], signature=b"bad")
    with pytest.raises(ValueError):
        verifier.verify(replace(bundle, subtree_cosignatures=tuple(sigs)))


def test_application_upload_size_limit_rejects_oversized_evidence() -> None:
    with pytest.raises(ValueError, match="8 MiB"):
        decode_standalone(b"x" * (MAX_UPLOAD_BYTES + 1))


def test_landmark_evidence_cannot_supply_trust_or_name_a_stale_landmark() -> None:
    now = 1_900_000_000
    state = create_demo_state()
    index = issue_demo_certificate(state, "security-eval.example")
    landmark = allocate_landmark(state, now=now)
    assert landmark is not None
    evidence = make_landmark_evidence(state, index)
    verifier_bytes = evidence.to_bytes()
    root = json.loads(verifier_bytes)
    root["trusted_subtree_hash"] = "00"
    with pytest.raises(ValueError, match="missing or unknown"):
        type(evidence).from_bytes(json.dumps(root, separators=(",", ":")).encode())
    with pytest.raises(ValueError, match="unavailable"):
        verify_landmark_evidence(
            state,
            replace(evidence, landmark_number=landmark.number + 99),
            now=now,
        )
    with pytest.raises(ValueError, match="expired|active"):
        verify_landmark_evidence(state, evidence, now=landmark.expiration_time + 1)


def test_application_sessions_have_distinct_keys_and_hide_key_objects_from_repr() -> None:
    first, second = create_demo_state(), create_demo_state()
    assert first.ca_provider.serialize_public_key(first.ca_key_pair.public_key) != (
        second.ca_provider.serialize_public_key(second.ca_key_pair.public_key)
    )
    assert "ca_key_pair=" not in repr(first)
    assert "witness_key_pair=" not in repr(first)
