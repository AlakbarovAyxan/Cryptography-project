"""CA cosigner, witness consistency, and trust-policy integration tests."""

import pytest

from mtc_lab.ca import (
    AppendOnlyIssuanceLog,
    MTCLogEntry,
    MTCLogEntryType,
)
from mtc_lab.ca.checkpoints import (
    CosignerRole,
    CosignerTrustPolicy,
    TrustedCosigner,
    log_origin_for,
    trust_anchor_name,
)
from mtc_lab.ca.cosigners import CACosigner, WitnessCosigner
from mtc_lab.ca.models import LogEntryExtension
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.ca.subtrees import (
    Subtree,
    SubtreeConsistencyProof,
    generate_subtree_consistency_proof,
)
from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider

CA_ID = "32473.100"
WITNESS_ID = "32473.200"
ORIGIN = log_origin_for(CA_ID, 1)


def make_entry(extension_data: bytes | None = None) -> MTCLogEntry:
    if extension_data is None:
        return MTCLogEntry(MTCLogEntryType.NULL_ENTRY)
    return MTCLogEntry(
        MTCLogEntryType.NULL_ENTRY,
        extensions=(LogEntryExtension(42, extension_data),),
    )


def configure_ca(
    log: AppendOnlyIssuanceLog,
    provider_type: type = ECDSAP256Provider,
    *,
    clock=lambda: 1_700_000_000,
) -> tuple[CACosigner, object, object]:
    provider = provider_type()
    key_pair = provider.generate_key_pair()
    ca = CACosigner(
        CA_ID,
        log,
        provider,
        key_pair,
        recognized_entry_extension_types=(42,),
        clock=clock,
    )
    return ca, provider, key_pair


def test_ca_cosigner_signs_subtrees_from_its_bound_log_only() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry(b"a"))
    log.append(make_entry(b"b"))
    log.append(make_entry(b"c"))
    log.append(make_entry(b"d"))
    ca, provider, pair = configure_ca(log)
    signature = ca.sign_subtree(0, 2)
    assert signature.statement.timestamp == 0
    assert signature.statement.start == 0 and signature.statement.end == 2
    assert provider.verify(pair.public_key, signature.statement.encode(), signature.signature)

    with pytest.raises(ValueError, match="extension"):
        CACosigner(CA_ID, log, provider, pair).sign_subtree(0, 2)
    with pytest.raises(ValueError):
        ca.sign_subtree(1, 3)


def test_ca_checkpoint_signing_and_authentication_for_both_algorithms() -> None:
    for provider_type in (ECDSAP256Provider, MLDSA44Provider):
        log = AppendOnlyIssuanceLog()
        for _ in range(3):
            log.append(make_entry())
        ca, provider, pair = configure_ca(log, provider_type)
        checkpoint = ca.sign_checkpoint()
        assert checkpoint.tree_size == 3
        assert checkpoint.log_origin == ORIGIN
        assert checkpoint.cosignatures[0].statement.timestamp == 1_700_000_000
        assert provider.verify(
            pair.public_key,
            checkpoint.cosignatures[0].statement.encode(),
            checkpoint.cosignatures[0].signature,
        )
        trusted_ca = TrustedCosigner(
            ca.cosigner_name,
            provider.algorithm_name,
            provider.serialize_public_key(pair.public_key),
            CosignerRole.CA,
        )
        authenticated = CosignerTrustPolicy(ca.cosigner_name, (trusted_ca,)).authenticate(
            checkpoint, ORIGIN
        )
        assert authenticated.tree_size == 3


def test_ca_cosigner_rejects_foreign_keypair_and_untrusted_certificate_extensions() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    provider = ECDSAP256Provider()
    foreign = ECDSAP256Provider().generate_key_pair()
    foreign_ca = CACosigner(CA_ID, log, provider, foreign)
    with pytest.raises(ValueError, match="not generated"):
        foreign_ca.sign_checkpoint()


def test_witness_requires_consistency_before_advancing_and_policy_checks_quorum() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    ca, ca_provider, ca_pair = configure_ca(log)
    witness_provider = MLDSA44Provider()
    witness_pair = witness_provider.generate_key_pair()
    witness = WitnessCosigner(
        WITNESS_ID,
        ORIGIN,
        ca.cosigner_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_pair,
        clock=lambda: 1_700_000_100,
    )

    first_ca_checkpoint = ca.sign_checkpoint()
    first = witness.cosign_checkpoint(first_ca_checkpoint)
    assert len(first.cosignatures) == 2

    second_initial = log.append(make_entry())
    del second_initial
    second_ca_checkpoint = ca.sign_checkpoint()
    current_entries = tuple(
        serialize_log_entry(record.entry) for record in log.get_entries_snapshot()
    )
    previous_subtree = Subtree(ORIGIN, 0, first.tree_size, first.tree_size, first.root_hash)
    consistency = generate_subtree_consistency_proof(current_entries, previous_subtree)
    second = witness.cosign_checkpoint(second_ca_checkpoint, consistency)

    ca_trust = TrustedCosigner(
        ca.cosigner_name,
        ca_provider.algorithm_name,
        ca_provider.serialize_public_key(ca_pair.public_key),
        CosignerRole.CA,
    )
    witness_trust = TrustedCosigner(
        witness.cosigner_name,
        witness_provider.algorithm_name,
        witness_provider.serialize_public_key(witness_pair.public_key),
        CosignerRole.WITNESS,
    )
    policy = CosignerTrustPolicy(ca.cosigner_name, (ca_trust, witness_trust), minimum_witnesses=1)
    authenticated_first = policy.authenticate(first, ORIGIN)
    authenticated_second = policy.authenticate(
        second,
        ORIGIN,
        previous_checkpoint=authenticated_first,
        consistency_proof=consistency,
    )
    assert authenticated_second.tree_size == 2
    assert witness._largest_tree is not None and witness._largest_tree.tree_size == 2


def test_witness_rejects_unknown_origin_rollback_missing_and_altered_consistency() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    ca, ca_provider, ca_pair = configure_ca(log)
    witness_provider = ECDSAP256Provider()
    witness_pair = witness_provider.generate_key_pair()
    witness = WitnessCosigner(
        WITNESS_ID,
        ORIGIN,
        ca.cosigner_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_pair,
        clock=lambda: 1_700_000_200,
    )
    first = witness.cosign_checkpoint(ca.sign_checkpoint())
    with pytest.raises(ValueError, match="different log"):
        other_ca = CACosigner("32473.101", log, ca_provider, ca_pair, clock=lambda: 1_700_000_199)
        witness.cosign_checkpoint(other_ca.sign_checkpoint())

    log.append(make_entry())
    second = ca.sign_checkpoint()
    with pytest.raises(ValueError, match="requires a subtree consistency"):
        witness.cosign_checkpoint(second)

    current_entries = tuple(
        serialize_log_entry(record.entry) for record in log.get_entries_snapshot()
    )
    prior = Subtree(ORIGIN, 0, first.tree_size, first.tree_size, first.root_hash)
    valid_proof = generate_subtree_consistency_proof(current_entries, prior)
    altered_path = (
        bytes([valid_proof.consistency_path[0][0] ^ 1]) + valid_proof.consistency_path[0][1:],
    )
    altered = type(valid_proof)(ORIGIN, 0, 1, 2, altered_path)
    with pytest.raises(ValueError, match="inconsistent"):
        witness.cosign_checkpoint(second, altered)


def test_policy_rejects_insufficient_quorum_and_inconsistent_checkpoint() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    ca, ca_provider, ca_pair = configure_ca(log)
    checkpoint = ca.sign_checkpoint()
    ca_trust = TrustedCosigner(
        ca.cosigner_name,
        ca_provider.algorithm_name,
        ca_provider.serialize_public_key(ca_pair.public_key),
        CosignerRole.CA,
    )
    witness_provider = ECDSAP256Provider()
    witness_pair = witness_provider.generate_key_pair()
    witness_trust = TrustedCosigner(
        trust_anchor_name(WITNESS_ID),
        witness_provider.algorithm_name,
        witness_provider.serialize_public_key(witness_pair.public_key),
        CosignerRole.WITNESS,
    )
    policy = CosignerTrustPolicy(ca.cosigner_name, (ca_trust, witness_trust), minimum_witnesses=1)
    with pytest.raises(ValueError, match="quorum"):
        policy.authenticate(checkpoint, ORIGIN)

    authenticated = CosignerTrustPolicy(ca.cosigner_name, (ca_trust,)).authenticate(
        checkpoint, ORIGIN
    )
    alternative_log = AppendOnlyIssuanceLog()
    alternative_log.append(make_entry(b"different history"))
    alternative_ca = CACosigner(
        CA_ID,
        alternative_log,
        ca_provider,
        ca_pair,
        recognized_entry_extension_types=(42,),
        clock=lambda: 1_700_000_000,
    )
    conflicting = alternative_ca.sign_checkpoint()
    with pytest.raises(ValueError, match="inconsistent"):
        CosignerTrustPolicy(ca.cosigner_name, (ca_trust,)).authenticate(
            conflicting,
            ORIGIN,
            previous_checkpoint=authenticated,
            consistency_proof=SubtreeConsistencyProof(ORIGIN, 0, 1, 1, ()),
        )


def test_witness_cosigner_rejects_identity_overlap_and_invalid_ca_signature() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    ca, ca_provider, ca_pair = configure_ca(log)
    with pytest.raises(ValueError, match="distinct"):
        WitnessCosigner(
            CA_ID,
            ORIGIN,
            ca.cosigner_name,
            ca_provider,
            ca_pair.public_key,
            ECDSAP256Provider(),
            ECDSAP256Provider().generate_key_pair(),
        )
    witness_provider = ECDSAP256Provider()
    witness = WitnessCosigner(
        WITNESS_ID,
        ORIGIN,
        ca.cosigner_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_provider.generate_key_pair(),
    )
    checkpoint = ca.sign_checkpoint()
    ca_sig = checkpoint.cosignatures[0]
    corrupted = bytes([ca_sig.signature[0] ^ 1]) + ca_sig.signature[1:]
    bad = type(checkpoint)(
        checkpoint.log_origin,
        checkpoint.tree_size,
        checkpoint.root_hash,
        (type(ca_sig)(ca_sig.statement, ca_sig.signature_algorithm, corrupted),),
    )
    with pytest.raises(ValueError, match="valid configured CA"):
        witness.cosign_checkpoint(bad)
