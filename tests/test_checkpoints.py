"""Tests for the exact CosignedSubtree encoding and checkpoint trust policy."""

import struct
from dataclasses import replace

import pytest

from mtc_lab.ca.checkpoints import (
    DOMAIN_SEPARATION_LABEL,
    Cosignature,
    CosignedSubtree,
    CosignerRole,
    CosignerTrustPolicy,
    SignedCheckpoint,
    TrustedCosigner,
    log_origin_for,
    trust_anchor_name,
)
from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider
from mtc_lab.merkle.hashing import sha256


@pytest.mark.parametrize("provider_type", [ECDSAP256Provider, MLDSA44Provider])
def test_exact_cosigned_subtree_wire_encoding_and_real_signatures(provider_type: type) -> None:
    provider = provider_type()
    pair = provider.generate_key_pair()
    cosigner = trust_anchor_name("32473.100")
    origin = log_origin_for("32473.100", 7)
    root = sha256(b"checkpoint root")
    statement = CosignedSubtree(cosigner, 123456789, origin, 0, 3, root)
    expected = b"".join(
        (
            DOMAIN_SEPARATION_LABEL,
            bytes((len(cosigner),)),
            cosigner,
            struct.pack(">Q", 123456789),
            bytes((len(origin),)),
            origin,
            struct.pack(">Q", 0),
            struct.pack(">Q", 3),
            root,
        )
    )
    assert len(DOMAIN_SEPARATION_LABEL) == 12
    assert statement.encode() == expected
    signature = provider.sign(pair, statement.encode())
    assert provider.verify(pair.public_key, expected, signature)
    assert not provider.verify(pair.public_key, expected + b"tampered", signature)


def test_timestamp_and_range_rules_and_oid_identity_format() -> None:
    name = trust_anchor_name("32473.100")
    origin = log_origin_for("32473.100", 1)
    assert name == b"oid/1.3.6.1.4.1.32473.100"
    assert origin == b"oid/1.3.6.1.4.1.32473.100.0.1"
    CosignedSubtree(name, 0, origin, 8, 13, sha256(b"subtree"))
    with pytest.raises(ValueError, match="start at zero"):
        CosignedSubtree(name, 1, origin, 8, 13, sha256(b"subtree"))
    with pytest.raises(ValueError):
        CosignedSubtree(name, -1, origin, 0, 1, sha256(b"subtree"))
    with pytest.raises(ValueError):
        trust_anchor_name("032473.100")
    with pytest.raises(ValueError):
        log_origin_for("32473.100", 0)


def _sign_checkpoint(
    provider_type: type, *, size: int = 4
) -> tuple[object, object, SignedCheckpoint]:
    provider = provider_type()
    pair = provider.generate_key_pair()
    name = trust_anchor_name("32473.100")
    origin = log_origin_for("32473.100", 1)
    root = sha256(f"root-{size}".encode())
    statement = CosignedSubtree(name, 1000 + size, origin, 0, size, root)
    signature = provider.sign(pair, statement.encode())
    checkpoint = SignedCheckpoint(
        origin,
        size,
        root,
        (Cosignature(statement, provider.algorithm_name, signature),),
    )
    return provider, pair, checkpoint


@pytest.mark.parametrize("provider_type", [ECDSAP256Provider, MLDSA44Provider])
def test_trust_policy_authenticates_checkpoint_with_trusted_public_key(provider_type: type) -> None:
    provider, pair, checkpoint = _sign_checkpoint(provider_type)
    trust = TrustedCosigner(
        checkpoint.cosignatures[0].cosigner_name,
        provider.algorithm_name,
        provider.serialize_public_key(pair.public_key),
        CosignerRole.CA,
    )
    policy = CosignerTrustPolicy(trust.cosigner_name, (trust,))
    authenticated = policy.authenticate(checkpoint, checkpoint.log_origin)
    assert authenticated.signed_checkpoint == checkpoint
    assert authenticated.authenticated_cosigners == (trust.cosigner_name,)
    assert authenticated.root_hash == checkpoint.root_hash


def test_checkpoint_tampering_wrong_key_wrong_origin_and_malformed_signature_fail_closed() -> None:
    provider, pair, checkpoint = _sign_checkpoint(ECDSAP256Provider)
    ca_name = checkpoint.cosignatures[0].cosigner_name
    trusted = TrustedCosigner(
        ca_name,
        provider.algorithm_name,
        provider.serialize_public_key(pair.public_key),
        CosignerRole.CA,
    )
    policy = CosignerTrustPolicy(ca_name, (trusted,))

    original = checkpoint.cosignatures[0]
    for changed_statement in (
        replace(original.statement, subtree_hash=sha256(b"changed root")),
        replace(original.statement, timestamp=original.statement.timestamp + 1),
        replace(original.statement, end=original.statement.end + 1),
        replace(original.statement, log_origin=b"oid/other"),
    ):
        changed_checkpoint = SignedCheckpoint(
            changed_statement.log_origin,
            changed_statement.end,
            changed_statement.subtree_hash,
            (Cosignature(changed_statement, original.signature_algorithm, original.signature),),
        )
        with pytest.raises(ValueError):
            policy.authenticate(changed_checkpoint, checkpoint.log_origin)

    altered_sig = bytes([original.signature[0] ^ 1]) + original.signature[1:]
    bad_signature_checkpoint = SignedCheckpoint(
        checkpoint.log_origin,
        checkpoint.tree_size,
        checkpoint.root_hash,
        (Cosignature(original.statement, original.signature_algorithm, altered_sig),),
    )
    with pytest.raises(ValueError, match="invalid cosignature"):
        policy.authenticate(bad_signature_checkpoint, checkpoint.log_origin)
    with pytest.raises(ValueError, match="log origin"):
        policy.authenticate(checkpoint, b"other log")

    wrong_provider = ECDSAP256Provider()
    wrong_pair = wrong_provider.generate_key_pair()
    wrong_trust = TrustedCosigner(
        ca_name,
        provider.algorithm_name,
        wrong_provider.serialize_public_key(wrong_pair.public_key),
        CosignerRole.CA,
    )
    with pytest.raises(ValueError, match="invalid cosignature"):
        CosignerTrustPolicy(ca_name, (wrong_trust,)).authenticate(checkpoint, checkpoint.log_origin)


def test_unsigned_snapshot_unknown_cosigner_and_missing_ca_are_rejected() -> None:
    provider, pair, checkpoint = _sign_checkpoint(ECDSAP256Provider)
    signature = checkpoint.cosignatures[0]
    ca_name = signature.cosigner_name
    trust = TrustedCosigner(
        ca_name,
        provider.algorithm_name,
        provider.serialize_public_key(pair.public_key),
        CosignerRole.CA,
    )
    policy = CosignerTrustPolicy(ca_name, (trust,))
    with pytest.raises(TypeError):
        policy.authenticate(object(), checkpoint.log_origin)  # type: ignore[arg-type]

    unknown_provider = ECDSAP256Provider()
    unknown_pair = unknown_provider.generate_key_pair()
    unknown_statement = CosignedSubtree(
        trust_anchor_name("32473.200"),
        77,
        checkpoint.log_origin,
        0,
        checkpoint.tree_size,
        checkpoint.root_hash,
    )
    unknown_sig = unknown_provider.sign(unknown_pair, unknown_statement.encode())
    with_unknown = checkpoint.add_cosignature(
        Cosignature(unknown_statement, unknown_provider.algorithm_name, unknown_sig)
    )
    with pytest.raises(ValueError, match="unknown cosigner"):
        policy.authenticate(with_unknown, checkpoint.log_origin)

    with pytest.raises(ValueError, match="CA cosigner"):
        CosignerTrustPolicy(b"missing", (trust,))


def test_checkpoint_model_rejects_empty_or_inconsistent_cosignatures() -> None:
    provider, pair, checkpoint = _sign_checkpoint(ECDSAP256Provider)
    signature = checkpoint.cosignatures[0]
    with pytest.raises(ValueError):
        SignedCheckpoint(checkpoint.log_origin, checkpoint.tree_size, checkpoint.root_hash, ())
    with pytest.raises(ValueError, match="complete checkpoint"):
        SignedCheckpoint(
            checkpoint.log_origin,
            checkpoint.tree_size,
            checkpoint.root_hash,
            (
                Cosignature(
                    replace(signature.statement, end=checkpoint.tree_size + 1),
                    signature.signature_algorithm,
                    signature.signature,
                ),
            ),
        )
    der = provider.serialize_public_key(pair.public_key)
    with pytest.raises(ValueError):
        provider.load_public_key(der[:-1])
