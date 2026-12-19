"""Landmark sequence, allocation, trusted references, and relative verification."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from mtc_lab.ca import (
    AppendOnlyIssuanceLog,
    CertificateValidity,
    Landmark,
    LandmarkAllocator,
    LandmarkSequence,
    LogEntryExtension,
    MTCLogEntry,
    MTCLogEntryType,
    TBSCertificateLogEntry,
    derive_landmark_subtrees,
    find_subtree_intervals,
    hash_subject_public_key_info,
)
from mtc_lab.ca.checkpoints import (
    CosignerRole,
    CosignerTrustPolicy,
    TrustedCosigner,
    log_origin_for,
)
from mtc_lab.ca.cosigners import CACosigner, WitnessCosigner
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.ca.subtrees import generate_subtree_consistency_proof
from mtc_lab.client import (
    LandmarkRelativeVerifier,
    LandmarkUnavailableError,
    TrustedSubtreeStore,
    construct_landmark_relative_evidence,
)
from mtc_lab.crypto import ECDSAP256Provider
from mtc_lab.merkle import MerkleTree

CA_ID = "32473.100"
WITNESS_ID = "32473.200"
LOG_NUMBER = 2
ORIGIN = log_origin_for(CA_ID, LOG_NUMBER)
NOW = 1_700_000_000
ALGORITHM_DER = b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"


def certificate_entry() -> MTCLogEntry:
    tbs = TBSCertificateLogEntry(
        version=2,
        issuer=b"\x30\x00",
        validity=CertificateValidity(
            datetime.fromtimestamp(NOW - 1000, UTC),
            datetime.fromtimestamp(NOW + 500, UTC),
        ),
        subject=b"\x30\x00",
        subject_public_key_algorithm=ALGORITHM_DER,
        subject_public_key_info_hash=hash_subject_public_key_info(b"landmark test SPKI"),
    )
    return MTCLogEntry(MTCLogEntryType.TBS_CERT_ENTRY, tbs_certificate_log_entry=tbs)


def test_sequence_rules_and_append_only_snapshots() -> None:
    sequence = LandmarkSequence()
    initial = sequence.landmarks
    assert initial == (Landmark(0, 0, 0),)
    sequence.append(Landmark(1, 4, 100))
    assert initial == (Landmark(0, 0, 0),)
    assert sequence.landmarks == (Landmark(0, 0, 0), Landmark(1, 4, 100))
    with pytest.raises(ValueError, match="landmark zero"):
        Landmark(0, 1, 0)
    with pytest.raises(ValueError, match="landmark zero"):
        Landmark(0, 0, 1)
    for invalid in (
        (Landmark(1, 0, 0),),
        (Landmark(0, 0, 0), Landmark(2, 4, 100)),
        (Landmark(0, 0, 0), Landmark(1, 4, 100), Landmark(2, 4, 101)),
        (Landmark(0, 0, 0), Landmark(1, 4, 100), Landmark(2, 5, 99)),
    ):
        with pytest.raises(ValueError):
            LandmarkSequence(invalid)
    with pytest.raises(ValueError, match="consecutive"):
        sequence.append(Landmark(3, 5, 110))
    with pytest.raises(ValueError, match="strictly increase"):
        sequence.append(Landmark(2, 4, 110))
    with pytest.raises(ValueError, match="must not decrease"):
        sequence.append(Landmark(2, 5, 99))


def test_exact_two_subtree_partition_matches_draft_section_4_5() -> None:
    assert find_subtree_intervals(0, 0) == ((0, 0), (0, 0))
    assert find_subtree_intervals(3, 4) == ((3, 4), (4, 4))
    assert find_subtree_intervals(5, 13) == ((4, 8), (8, 13))
    values = tuple(f"entry-{index}".encode() for index in range(13))
    zero = Landmark(0, 0, 0)
    previous, first = Landmark(1, 5, 400), Landmark(2, 13, 500)
    empty_pair = derive_landmark_subtrees(values, ORIGIN, zero)
    assert [(item.start, item.end) for item in empty_pair] == [(0, 0), (0, 0)]
    left, right = derive_landmark_subtrees(values, ORIGIN, first, previous)
    assert (left.start, left.end) == (4, 8)
    assert (right.start, right.end) == (8, 13)
    assert left.subtree_hash == MerkleTree(values[4:8]).root_hash
    assert right.subtree_hash == MerkleTree(values[8:13]).root_hash
    with pytest.raises(ValueError, match="exceeds"):
        derive_landmark_subtrees(values[:12], ORIGIN, first, previous)
    with pytest.raises(ValueError, match="previous landmark"):
        derive_landmark_subtrees(values, ORIGIN, first, Landmark(3, 10, 500))
    with pytest.raises(ValueError, match="interval"):
        find_subtree_intervals(4, 3)


def test_allocator_follows_fixed_time_buckets_and_skips_duplicate_tree_sizes() -> None:
    sequence = LandmarkSequence()
    allocator = LandmarkAllocator(
        sequence, maximum_certificate_lifetime=100, time_between_landmarks=10
    )
    first = allocator.allocate(3, now=21)
    assert first == Landmark(1, 3, 121)
    assert allocator.allocate(3, now=22) is None
    # At most one allocation attempt per non-overlapping interval.
    assert allocator.allocate(4, now=29) is None
    second = allocator.allocate(4, now=30)
    assert second == Landmark(2, 4, 130)
    assert allocator.allocate(4, now=40) is None
    assert len(sequence.landmarks) == 3
    with pytest.raises(ValueError, match="roll back"):
        allocator.allocate(2, now=50)
    with pytest.raises(ValueError, match="positive integer"):
        LandmarkAllocator(sequence, maximum_certificate_lifetime=0, time_between_landmarks=1)


def make_reference_context(log: AppendOnlyIssuanceLog, expiry: int = NOW + 1000):
    ca_provider = ECDSAP256Provider()
    ca_pair = ca_provider.generate_key_pair()
    witness_provider = ECDSAP256Provider()
    witness_pair = witness_provider.generate_key_pair()
    ca = CACosigner(CA_ID, log, ca_provider, ca_pair, clock=lambda: NOW)
    checkpoint = ca.sign_checkpoint()
    witness = WitnessCosigner(
        WITNESS_ID,
        ORIGIN,
        ca.cosigner_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_pair,
        clock=lambda: NOW + 1,
    )
    checkpoint = witness.cosign_checkpoint(checkpoint)
    policy = CosignerTrustPolicy(
        ca.cosigner_name,
        (
            TrustedCosigner(
                ca.cosigner_name,
                ca_provider.algorithm_name,
                ca_provider.serialize_public_key(ca_pair.public_key),
                CosignerRole.CA,
            ),
            TrustedCosigner(
                witness.cosigner_name,
                witness_provider.algorithm_name,
                witness_provider.serialize_public_key(witness_pair.public_key),
                CosignerRole.WITNESS,
            ),
        ),
        minimum_witnesses=1,
    )
    sequence = LandmarkSequence()
    allocator = LandmarkAllocator(
        sequence,
        maximum_certificate_lifetime=expiry - NOW,
        time_between_landmarks=60,
    )
    assert allocator.allocate(3, now=NOW) == Landmark(1, 3, expiry)
    records = log.get_entries_snapshot()
    serialized = tuple(serialize_log_entry(record.entry) for record in records)
    subtrees = derive_landmark_subtrees(serialized, ORIGIN, sequence.get(1), sequence.get(0))
    proofs = tuple(generate_subtree_consistency_proof(serialized, subtree) for subtree in subtrees)
    return ca, checkpoint, sequence, subtrees, proofs, policy


def make_log(size: int = 5) -> AppendOnlyIssuanceLog:
    log = AppendOnlyIssuanceLog(LOG_NUMBER)
    log.append(MTCLogEntry(MTCLogEntryType.NULL_ENTRY))
    log.append(certificate_entry())
    for _ in range(size - 2):
        log.append(MTCLogEntry(MTCLogEntryType.NULL_ENTRY))
    return log


def configure_trusted_store(maximum: int = 3):
    log = make_log()
    _, checkpoint, sequence, subtrees, proofs, policy = make_reference_context(log)
    store = TrustedSubtreeStore(maximum_active_landmarks_per_ca=maximum)
    trusted = store.add_verified_landmark(
        ca_id=CA_ID,
        log_number=LOG_NUMBER,
        landmark=sequence.get(1),
        previous_landmark=sequence.get(0),
        subtrees=subtrees,
        reference_checkpoint=checkpoint,
        consistency_proofs=proofs,
        trust_policy=policy,
        now=NOW + 10,
    )
    return log, sequence, store, trusted


def test_trusted_reference_checkpoint_and_subtrees_are_authenticated_before_store() -> None:
    log, sequence, store, trusted = configure_trusted_store()
    assert len(trusted) == 2
    assert all(item.reference_checkpoint.tree_size == log.get_tree_size() for item in trusted)
    assert all(item.authenticated_cosigners for item in trusted)
    assert store.list_active(CA_ID, now=NOW + 10) == trusted
    assert (
        store.get_subtree(CA_ID, ORIGIN, 1, trusted[0].start, trusted[0].end, now=NOW + 10)
        == trusted[0]
    )
    assert sequence.get(1).tree_size == 3


def test_store_rejects_bad_ca_log_expiry_reference_checkpoint_hash_and_limit() -> None:
    log, _, store, records = configure_trusted_store(maximum=1)
    _, checkpoint, sequence, _, _, policy = make_reference_context(log)
    landmark_two = Landmark(2, 4, NOW + 2000)
    previous_serialized = tuple(
        serialize_log_entry(record.entry) for record in log.get_entries_snapshot()
    )
    subtrees = derive_landmark_subtrees(previous_serialized, ORIGIN, landmark_two, sequence.get(1))
    proofs = tuple(
        generate_subtree_consistency_proof(previous_serialized, subtree) for subtree in subtrees
    )
    kwargs = dict(
        ca_id=CA_ID,
        log_number=LOG_NUMBER,
        landmark=landmark_two,
        previous_landmark=sequence.get(1),
        subtrees=subtrees,
        reference_checkpoint=checkpoint,
        consistency_proofs=proofs,
        trust_policy=policy,
        now=NOW + 10,
    )
    with pytest.raises(ValueError, match="maximum active"):
        store.add_verified_landmark(**kwargs)
    with pytest.raises(ValueError, match="CA identity"):
        store.add_verified_landmark(**{**kwargs, "ca_id": "32473.999"})
    with pytest.raises(ValueError, match="expired"):
        store.add_verified_landmark(
            **{**kwargs, "landmark": Landmark(2, 4, NOW + 1000), "now": NOW + 1001}
        )
    with pytest.raises(ValueError, match="wrong log origin"):
        TrustedSubtreeStore(maximum_active_landmarks_per_ca=1).add_verified_landmark(
            **{**kwargs, "log_number": 3}
        )
    bad_hash_subtrees = (
        replace(subtrees[0], subtree_hash=b"x" * 32),
        subtrees[1],
    )
    with pytest.raises(ValueError, match="inconsistent"):
        TrustedSubtreeStore().add_verified_landmark(
            **{
                **kwargs,
                "landmark": landmark_two,
                "subtrees": bad_hash_subtrees,
            }
        )
    bad_range_subtrees = (replace(subtrees[0], start=2, end=3), subtrees[1])
    with pytest.raises(ValueError, match="landmark interval"):
        TrustedSubtreeStore().add_verified_landmark(**{**kwargs, "subtrees": bad_range_subtrees})
    signatures = list(checkpoint.cosignatures)
    signature = signatures[0]
    signatures[0] = replace(
        signature, signature=bytes([signature.signature[0] ^ 1]) + signature.signature[1:]
    )
    bad_checkpoint = replace(checkpoint, cosignatures=tuple(signatures))
    with pytest.raises(ValueError, match="invalid cosignature"):
        TrustedSubtreeStore().add_verified_landmark(
            **{**kwargs, "reference_checkpoint": bad_checkpoint}
        )
    with pytest.raises(ValueError):
        replace(records[0], subtree_hash=b"invalid")


def test_landmark_relative_end_to_end_and_standalone_independent_flow() -> None:
    log, sequence, store, _ = configure_trusted_store()
    evidence = construct_landmark_relative_evidence(log, 1, CA_ID, sequence)
    assert evidence.landmark_number == 1
    assert evidence.inclusion_proof.start == 0
    assert evidence.inclusion_proof.end == 2
    report = LandmarkRelativeVerifier(store).verify(evidence, now=NOW + 10)
    assert report.certificate_authenticity and report.merkle_inclusion
    last_entry = construct_landmark_relative_evidence(log, 2, CA_ID, sequence)
    assert last_entry.inclusion_proof.start == 2
    assert last_entry.inclusion_proof.end == 3


def test_landmark_relative_verifier_rejects_bad_evidence_and_untrusted_references() -> None:
    log, sequence, store, trusted = configure_trusted_store()
    evidence = construct_landmark_relative_evidence(log, 1, CA_ID, sequence)
    verifier = LandmarkRelativeVerifier(store)
    with pytest.raises(ValueError, match="inclusion proof is invalid"):
        verifier.verify(
            replace(
                evidence,
                inclusion_proof=replace(
                    evidence.inclusion_proof,
                    inclusion_path=(b"x" * 32, *evidence.inclusion_proof.inclusion_path[1:]),
                ),
            ),
            now=NOW + 10,
        )
    tampered_entry = MTCLogEntry(
        MTCLogEntryType.NULL_ENTRY,
        extensions=(LogEntryExtension(99, b"altered entry"),),
    )
    with pytest.raises(ValueError, match="inclusion proof is invalid"):
        verifier.verify(
            replace(evidence, entry_data=serialize_log_entry(tampered_entry)),
            now=NOW + 10,
        )
    with pytest.raises(ValueError, match="unavailable"):
        verifier.verify(replace(evidence, landmark_number=99), now=NOW + 10)
    with pytest.raises(ValueError, match="unavailable"):
        verifier.verify(evidence, now=trusted[0].expiration_time)
    with pytest.raises(ValueError, match="does not match CA"):
        replace(evidence, ca_id="32473.999")
    with pytest.raises(ValueError, match="unavailable"):
        LandmarkRelativeVerifier(TrustedSubtreeStore()).verify(evidence, now=NOW + 10)
    assert not hasattr(evidence, "subtree_hash")
    with pytest.raises(TypeError):
        verifier.verify(object(), now=NOW + 10)  # type: ignore[arg-type]


def test_construction_waits_when_no_landmark_covers_entry() -> None:
    log = make_log()
    with pytest.raises(LandmarkUnavailableError, match="no allocated landmark"):
        construct_landmark_relative_evidence(log, 0, CA_ID, LandmarkSequence())
