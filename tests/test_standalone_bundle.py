"""Standalone bundle generation and independent client verification tests."""

import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from mtc_lab.ca import AppendOnlyIssuanceLog, MTCLogEntry, MTCLogEntryType
from mtc_lab.ca.checkpoints import (
    Cosignature,
    CosignedSubtree,
    CosignerRole,
    CosignerTrustPolicy,
    TrustedCosigner,
    log_origin_for,
    trust_anchor_name,
)
from mtc_lab.ca.cosigners import CACosigner, WitnessCosigner
from mtc_lab.ca.models import (
    CertificateValidity,
    TBSCertificateLogEntry,
    hash_subject_public_key_info,
)
from mtc_lab.ca.serialization import deserialize_log_entry, serialize_log_entry
from mtc_lab.ca.subtrees import SubtreeConsistencyProof
from mtc_lab.client import (
    StandaloneBundleVerifier,
    StandaloneMTCBundle,
    create_standalone_bundle,
)
from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider

CA_ID = "32473.100"
WITNESS_ID = "32473.200"
ORIGIN = log_origin_for(CA_ID, 1)
ALGORITHM_DER = b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
NOW = datetime(2030, 1, 1, tzinfo=UTC)
EPOCH = int(NOW.timestamp())


def certificate_entry() -> MTCLogEntry:
    tbs = TBSCertificateLogEntry(
        version=2,
        issuer=b"\x30\x00",
        validity=CertificateValidity(
            datetime(2029, 1, 1, tzinfo=UTC), datetime(2031, 1, 1, tzinfo=UTC)
        ),
        subject=b"\x30\x00",
        subject_public_key_algorithm=ALGORITHM_DER,
        subject_public_key_info_hash=hash_subject_public_key_info(b"test SPKI DER"),
    )
    return MTCLogEntry(MTCLogEntryType.TBS_CERT_ENTRY, tbs_certificate_log_entry=tbs)


def scenario(provider_type: type = ECDSAP256Provider):
    ca_provider = provider_type()
    ca_pair = ca_provider.generate_key_pair()
    witness_provider = provider_type()
    witness_pair = witness_provider.generate_key_pair()
    log = AppendOnlyIssuanceLog()
    log.append(certificate_entry())
    log.append(MTCLogEntry(MTCLogEntryType.NULL_ENTRY))
    log.append(MTCLogEntry(MTCLogEntryType.NULL_ENTRY))
    ca = CACosigner(CA_ID, log, ca_provider, ca_pair, clock=lambda: EPOCH)
    checkpoint = ca.sign_checkpoint()
    witness = WitnessCosigner(
        WITNESS_ID,
        ORIGIN,
        ca.cosigner_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_pair,
        clock=lambda: EPOCH + 1,
    )
    checkpoint = witness.cosign_checkpoint(checkpoint)
    ca_subtree_signature = ca.sign_subtree(0, 2)
    witness_statement = CosignedSubtree(
        trust_anchor_name(WITNESS_ID),
        0,
        ORIGIN,
        0,
        2,
        ca_subtree_signature.statement.subtree_hash,
    )
    witness_subtree_signature = Cosignature(
        witness_statement,
        witness_provider.algorithm_name,
        witness_provider.sign(witness_pair, witness_statement.encode()),
    )
    trusted = (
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
    )
    policy = CosignerTrustPolicy(ca.cosigner_name, trusted, minimum_witnesses=1)
    bundle = create_standalone_bundle(
        log,
        0,
        (ca_subtree_signature, witness_subtree_signature),
        checkpoint,
        subtree_start=0,
        subtree_end=2,
    )
    verifier = StandaloneBundleVerifier(
        policy, ORIGIN, clock=lambda: NOW, maximum_future_skew_seconds=10
    )
    return bundle, verifier, ca_provider, witness_provider


@pytest.mark.parametrize("provider_type", [ECDSAP256Provider, MLDSA44Provider])
def test_end_to_end_standalone_bundle_and_independent_verification(provider_type: type) -> None:
    bundle, verifier, _, _ = scenario(provider_type)
    encoded = bundle.to_bytes()
    report = verifier.verify(encoded)
    assert StandaloneMTCBundle.from_bytes(encoded) == bundle
    assert deserialize_log_entry(bundle.entry_data).entry_type == MTCLogEntryType.TBS_CERT_ENTRY
    assert report.entry_integrity
    assert report.merkle_inclusion
    assert report.checkpoint_authenticity
    assert report.subtree_authenticity
    assert report.ca_authenticity
    assert report.certificate_authenticity
    assert report.transparency
    assert report.witness_quorum
    assert not report.checkpoint_consistency
    assert report.subtree_checkpoint_consistency


def test_bundle_encoding_is_deterministic_and_rejects_missing_duplicate_or_unknown_fields() -> None:
    bundle, verifier, _, _ = scenario()
    encoded = bundle.to_bytes()
    assert bundle.to_bytes() == encoded
    root = json.loads(encoded)
    del root["checkpoint"]
    with pytest.raises(ValueError, match="missing or unknown"):
        StandaloneMTCBundle.from_bytes(json.dumps(root, separators=(",", ":")).encode())
    with pytest.raises(ValueError, match="duplicate JSON"):
        StandaloneMTCBundle.from_bytes(encoded.replace(b"{", b'{"version":1,', 1))
    with pytest.raises(ValueError, match="canonical"):
        verifier.verify(encoded + b" ")
    with pytest.raises(ValueError):
        StandaloneMTCBundle.from_bytes(b"not json")


@pytest.mark.parametrize(
    "mutation, message",
    [
        ("entry", "inclusion proof"),
        ("root", "inconsistent with the checkpoint"),
        ("inclusion", "inclusion proof"),
        ("checkpoint_signature", "invalid cosignature"),
        ("subtree_signature", "invalid subtree cosignature"),
        ("origin", "incorrect log origin"),
        ("timestamp", "future"),
        ("consistency", "inconsistent with the checkpoint"),
    ],
)
def test_tampered_bundle_evidence_is_rejected(mutation: str, message: str) -> None:
    bundle, verifier, _, _ = scenario()
    if mutation == "entry":
        modified_entry = serialize_log_entry(MTCLogEntry(MTCLogEntryType.NULL_ENTRY))
        bad = replace(bundle, entry_data=modified_entry)
    elif mutation == "root":
        new_root = b"x" * 32
        signatures = tuple(
            replace(item, statement=replace(item.statement, subtree_hash=new_root))
            for item in bundle.checkpoint.cosignatures
        )
        bad_cp = replace(bundle.checkpoint, root_hash=new_root, cosignatures=signatures)
        bad = replace(bundle, checkpoint=bad_cp)
    elif mutation == "inclusion":
        path = (b"x" * 32, *bundle.inclusion_proof.inclusion_path[1:])
        bad = replace(bundle, inclusion_proof=replace(bundle.inclusion_proof, inclusion_path=path))
    elif mutation == "checkpoint_signature":
        signatures = list(bundle.checkpoint.cosignatures)
        item = signatures[0]
        signatures[0] = replace(item, signature=bytes([item.signature[0] ^ 1]) + item.signature[1:])
        bad = replace(bundle, checkpoint=replace(bundle.checkpoint, cosignatures=tuple(signatures)))
    elif mutation == "subtree_signature":
        item = bundle.subtree_cosignatures[0]
        signatures = (
            replace(item, signature=bytes([item.signature[0] ^ 1]) + item.signature[1:]),
            *bundle.subtree_cosignatures[1:],
        )
        bad = replace(bundle, subtree_cosignatures=signatures)
    elif mutation == "origin":
        bad = replace(bundle, subtree=replace(bundle.subtree, log_origin=b"wrong"))
    elif mutation == "timestamp":
        item = bundle.checkpoint.cosignatures[0]
        statement = replace(item.statement, timestamp=EPOCH + 100)
        bad_item = replace(item, statement=statement)
        bad = replace(
            bundle,
            checkpoint=replace(
                bundle.checkpoint, cosignatures=(bad_item, *bundle.checkpoint.cosignatures[1:])
            ),
        )
    else:
        bad = replace(
            bundle,
            subtree_consistency_proof=SubtreeConsistencyProof(ORIGIN, 0, 2, 3, (b"x" * 32,)),
        )
    with pytest.raises(ValueError, match=message):
        verifier.verify(bad)


def test_unknown_cosigner_and_missing_subtree_quorum_fail_closed() -> None:
    bundle, verifier, _, _ = scenario()
    with pytest.raises(ValueError, match="quorum"):
        CosignerTrustPolicy(
            trust_anchor_name(CA_ID),
            (verifier.trust_policy._trusted[trust_anchor_name(CA_ID)][0],),
            minimum_witnesses=1,
        )
    unknown = replace(
        bundle,
        subtree_cosignatures=(
            *bundle.subtree_cosignatures,
            replace(
                bundle.subtree_cosignatures[0],
                statement=replace(
                    bundle.subtree_cosignatures[0].statement,
                    cosigner_name=trust_anchor_name("32473.999"),
                ),
            ),
        ),
    )
    with pytest.raises(ValueError, match="unknown cosigner"):
        verifier.verify(unknown)


def test_unknown_ca_identity_and_unsupported_signature_algorithm_are_rejected() -> None:
    bundle, verifier, provider, _ = scenario()
    foreign_name = trust_anchor_name("32473.777")
    foreign_pair = provider.generate_key_pair()
    foreign_trust = TrustedCosigner(
        foreign_name,
        provider.algorithm_name,
        provider.serialize_public_key(foreign_pair.public_key),
        CosignerRole.CA,
    )
    foreign_policy = CosignerTrustPolicy(foreign_name, (foreign_trust,))
    with pytest.raises(ValueError, match="under the trusted CA"):
        StandaloneBundleVerifier(foreign_policy, ORIGIN)

    signature = bundle.checkpoint.cosignatures[0]
    unsupported = replace(signature, signature_algorithm="UNSUPPORTED")
    changed = replace(
        bundle,
        checkpoint=replace(
            bundle.checkpoint,
            cosignatures=(unsupported, *bundle.checkpoint.cosignatures[1:]),
        ),
    )
    with pytest.raises(ValueError, match="algorithm"):
        verifier.verify(changed)


def test_entry_decoder_rejects_noncanonical_or_malformed_entry_fields() -> None:
    encoded = serialize_log_entry(certificate_entry())
    value = json.loads(encoded)
    value["unexpected"] = True
    with pytest.raises(ValueError, match="missing or unknown"):
        deserialize_log_entry(json.dumps(value).encode())


def test_optional_checkpoint_consistency_is_required_and_verified_when_prior_is_included() -> None:
    bundle, verifier, _, _ = scenario()
    proof = SubtreeConsistencyProof(
        ORIGIN, 0, bundle.checkpoint.tree_size, bundle.checkpoint.tree_size, ()
    )
    linked = replace(
        bundle,
        previous_checkpoint=bundle.checkpoint,
        checkpoint_consistency_proof=proof,
    )
    assert verifier.verify(linked.to_bytes()).checkpoint_consistency
    broken = replace(
        linked,
        checkpoint_consistency_proof=SubtreeConsistencyProof(ORIGIN, 0, 3, 3, (b"z" * 32,)),
    )
    with pytest.raises(ValueError, match="inconsistent"):
        verifier.verify(broken)
