"""Domain-separated MTC subtree signatures and checkpoint trust models."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider, SignatureProvider

DOMAIN_SEPARATION_LABEL = b"subtree/v1\n\x00"
_OID_PREFIX = "oid/1.3.6.1.4.1."
_HASH_SIZE = 32
_UINT64_MAX = (1 << 64) - 1
_MAX_TREE_SIZE = (1 << 48) - 1


def trust_anchor_name(identifier_suffix: str) -> bytes:
    """Encode a trust-anchor suffix as the draft's `oid/1.3.6.1.4.1.` ASCII name."""
    if not isinstance(identifier_suffix, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*", identifier_suffix
    ):
        raise ValueError(
            "trust anchor identifier must be dotted decimal arcs without leading zeros"
        )
    value = (_OID_PREFIX + identifier_suffix).encode("ascii")
    if not 1 <= len(value) <= 255:
        raise ValueError("encoded trust anchor name must fit a one-byte TLS vector")
    return value


def log_origin_for(ca_id: str, log_number: int) -> bytes:
    """Derive a log origin by appending the MTC `logs(0)` arc and log number."""
    if (
        not isinstance(log_number, int)
        or isinstance(log_number, bool)
        or not 1 <= log_number <= 65535
    ):
        raise ValueError("log_number must be an integer from 1 through 65,535")
    return trust_anchor_name(f"{ca_id}.0.{log_number}")


def _valid_u64(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _UINT64_MAX


@dataclass(frozen=True)
class CosignedSubtree:
    """The exact draft-09 CosignedSubtree structure and TLS presentation encoding."""

    cosigner_name: bytes
    timestamp: int
    log_origin: bytes
    start: int
    end: int
    subtree_hash: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.cosigner_name, bytes) or not 1 <= len(self.cosigner_name) <= 255:
            raise ValueError("cosigner_name must contain 1 through 255 bytes")
        if not _valid_u64(self.timestamp):
            raise ValueError("timestamp must be an unsigned 64-bit integer")
        if not isinstance(self.log_origin, bytes) or not 1 <= len(self.log_origin) <= 255:
            raise ValueError("log_origin must contain 1 through 255 bytes")
        from mtc_lab.ca.subtrees import is_valid_subtree_range

        if not is_valid_subtree_range(self.start, self.end, self.end):
            raise ValueError("start and end must describe a valid subtree")
        if self.timestamp != 0 and self.start != 0:
            raise ValueError("timestamped subtree signatures must start at zero")
        if not isinstance(self.subtree_hash, bytes) or len(self.subtree_hash) != _HASH_SIZE:
            raise ValueError("subtree_hash must be a 32-byte SHA-256 digest")

    def encode(self) -> bytes:
        """Encode all fields exactly as the TLS presentation structure requires."""
        return b"".join(
            (
                DOMAIN_SEPARATION_LABEL,
                bytes((len(self.cosigner_name),)),
                self.cosigner_name,
                self.timestamp.to_bytes(8, "big"),
                bytes((len(self.log_origin),)),
                self.log_origin,
                self.start.to_bytes(8, "big"),
                self.end.to_bytes(8, "big"),
                self.subtree_hash,
            )
        )


@dataclass(frozen=True)
class Cosignature:
    """One cosigner's algorithm-tagged signature over its complete subtree statement."""

    statement: CosignedSubtree
    signature_algorithm: str
    signature: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.statement, CosignedSubtree):
            raise TypeError("statement must be a CosignedSubtree")
        if not isinstance(self.signature_algorithm, str) or not self.signature_algorithm:
            raise ValueError("signature_algorithm must be non-empty text")
        if not isinstance(self.signature, bytes) or not self.signature:
            raise ValueError("signature must be non-empty bytes")

    @property
    def cosigner_name(self) -> bytes:
        """Return the identity included in the signed structure."""
        return self.statement.cosigner_name


@dataclass(frozen=True)
class SignedCheckpoint:
    """A complete-tree checkpoint plus one or more timestamped cosignatures."""

    log_origin: bytes
    tree_size: int
    root_hash: bytes
    cosignatures: tuple[Cosignature, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.log_origin, bytes) or not 1 <= len(self.log_origin) <= 255:
            raise ValueError("log_origin must contain 1 through 255 bytes")
        if (
            not isinstance(self.tree_size, int)
            or isinstance(self.tree_size, bool)
            or not 0 <= self.tree_size <= _MAX_TREE_SIZE
        ):
            raise ValueError("tree_size is outside the MTC log range")
        if not isinstance(self.root_hash, bytes) or len(self.root_hash) != _HASH_SIZE:
            raise ValueError("root_hash must be a 32-byte SHA-256 digest")
        signatures = tuple(self.cosignatures)
        if not signatures or any(not isinstance(item, Cosignature) for item in signatures):
            raise ValueError("a signed checkpoint requires one or more Cosignature values")
        names: set[bytes] = set()
        for item in signatures:
            statement = item.statement
            if (
                statement.cosigner_name in names
                or statement.log_origin != self.log_origin
                or statement.timestamp == 0
                or statement.start != 0
                or statement.end != self.tree_size
                or statement.subtree_hash != self.root_hash
            ):
                raise ValueError("cosignature does not describe this complete checkpoint")
            names.add(statement.cosigner_name)
        object.__setattr__(self, "cosignatures", signatures)

    def add_cosignature(self, cosignature: Cosignature) -> SignedCheckpoint:
        """Return a new checkpoint with another distinct cosigner signature."""
        return SignedCheckpoint(
            self.log_origin,
            self.tree_size,
            self.root_hash,
            (*self.cosignatures, cosignature),
        )


class CosignerRole(Enum):
    """Trust-policy roles supported by this prototype."""

    CA = "ca"
    WITNESS = "witness"


@dataclass(frozen=True)
class TrustedCosigner:
    """An explicitly trusted cosigner identity, signing algorithm and DER public key."""

    cosigner_name: bytes
    signature_algorithm: str
    public_key_der: bytes
    role: CosignerRole

    def __post_init__(self) -> None:
        if not isinstance(self.cosigner_name, bytes) or not 1 <= len(self.cosigner_name) <= 255:
            raise ValueError("cosigner_name must contain 1 through 255 bytes")
        if self.signature_algorithm not in ("ECDSA-P256-SHA256", "ML-DSA-44"):
            raise ValueError("unsupported signature algorithm")
        if not isinstance(self.public_key_der, bytes) or not self.public_key_der:
            raise ValueError("public_key_der must be non-empty bytes")
        if not isinstance(self.role, CosignerRole):
            raise ValueError("role must be a CosignerRole")


@dataclass(frozen=True, init=False)
class AuthenticatedCheckpoint:
    """A checkpoint accepted by a configured trust policy."""

    signed_checkpoint: SignedCheckpoint
    authenticated_cosigners: tuple[bytes, ...]
    policy_name: str

    @classmethod
    def _from_policy(
        cls,
        signed_checkpoint: SignedCheckpoint,
        authenticated_cosigners: tuple[bytes, ...],
        policy_name: str,
    ) -> AuthenticatedCheckpoint:
        instance = object.__new__(cls)
        object.__setattr__(instance, "signed_checkpoint", signed_checkpoint)
        object.__setattr__(instance, "authenticated_cosigners", authenticated_cosigners)
        object.__setattr__(instance, "policy_name", policy_name)
        return instance

    @property
    def log_origin(self) -> bytes:
        return self.signed_checkpoint.log_origin

    @property
    def tree_size(self) -> int:
        return self.signed_checkpoint.tree_size

    @property
    def root_hash(self) -> bytes:
        return self.signed_checkpoint.root_hash


class CosignerTrustPolicy:
    """Fail-closed CA and optional witness authentication for checkpoints."""

    def __init__(
        self,
        ca_cosigner_name: bytes,
        trusted_cosigners: tuple[TrustedCosigner, ...] | list[TrustedCosigner],
        *,
        minimum_witnesses: int = 0,
        policy_name: str = "MTC prototype policy",
    ) -> None:
        if not isinstance(ca_cosigner_name, bytes) or not 1 <= len(ca_cosigner_name) <= 255:
            raise ValueError("ca_cosigner_name must contain 1 through 255 bytes")
        if not isinstance(minimum_witnesses, int) or isinstance(minimum_witnesses, bool):
            raise ValueError("minimum_witnesses must be a non-negative integer")
        if minimum_witnesses < 0:
            raise ValueError("minimum_witnesses must be a non-negative integer")
        if not isinstance(policy_name, str) or not policy_name:
            raise ValueError("policy_name must be non-empty text")

        self.ca_cosigner_name = ca_cosigner_name
        self.minimum_witnesses = minimum_witnesses
        self.policy_name = policy_name
        self._trusted: dict[bytes, tuple[TrustedCosigner, SignatureProvider, object]] = {}
        for cosigner in trusted_cosigners:
            if not isinstance(cosigner, TrustedCosigner):
                raise TypeError("trusted_cosigners must contain TrustedCosigner values")
            if cosigner.cosigner_name in self._trusted:
                raise ValueError("duplicate trusted cosigner identity")
            provider = self._provider_for(cosigner.signature_algorithm)
            public_key = provider.load_public_key(cosigner.public_key_der)
            self._trusted[cosigner.cosigner_name] = (cosigner, provider, public_key)

        ca_trust = self._trusted.get(ca_cosigner_name)
        if ca_trust is None or ca_trust[0].role is not CosignerRole.CA:
            raise ValueError("the configured CA cosigner must have a trusted CA public key")
        if (
            sum(item.role is CosignerRole.WITNESS for item, _, _ in self._trusted.values())
            < minimum_witnesses
        ):
            raise ValueError("trusted witness set is smaller than the required quorum")

    @staticmethod
    def _provider_for(algorithm: str) -> SignatureProvider:
        if algorithm == "ECDSA-P256-SHA256":
            return ECDSAP256Provider()
        if algorithm == "ML-DSA-44":
            return MLDSA44Provider()
        raise ValueError("unsupported signature algorithm")

    def authenticate(
        self,
        checkpoint: SignedCheckpoint,
        expected_log_origin: bytes,
        *,
        previous_checkpoint: AuthenticatedCheckpoint | None = None,
        consistency_proof: object | None = None,
    ) -> AuthenticatedCheckpoint:
        """Authenticate signatures and, when supplied, enforce checkpoint continuity."""
        if not isinstance(checkpoint, SignedCheckpoint):
            raise TypeError("checkpoint must be a SignedCheckpoint")
        if (
            not isinstance(expected_log_origin, bytes)
            or checkpoint.log_origin != expected_log_origin
        ):
            raise ValueError("checkpoint has an incorrect log origin")

        authenticated: list[bytes] = []
        witnesses: set[bytes] = set()
        for signature in checkpoint.cosignatures:
            trusted = self._trusted.get(signature.cosigner_name)
            if trusted is None:
                raise ValueError("checkpoint contains an unknown cosigner")
            cosigner, provider, public_key = trusted
            if signature.signature_algorithm != cosigner.signature_algorithm:
                raise ValueError("cosignature algorithm does not match trusted configuration")
            if cosigner.role is CosignerRole.CA and cosigner.cosigner_name != self.ca_cosigner_name:
                raise ValueError("unexpected CA cosigner")
            if not provider.verify(public_key, signature.statement.encode(), signature.signature):
                raise ValueError("invalid cosignature")
            authenticated.append(cosigner.cosigner_name)
            if cosigner.role is CosignerRole.WITNESS:
                witnesses.add(cosigner.cosigner_name)

        if self.ca_cosigner_name not in authenticated:
            raise ValueError("required CA cosigner signature is missing")
        if len(witnesses) < self.minimum_witnesses:
            raise ValueError("checkpoint does not meet the witness quorum")

        if previous_checkpoint is None:
            if consistency_proof is not None:
                raise ValueError("consistency proof requires a previous authenticated checkpoint")
        else:
            if not isinstance(previous_checkpoint, AuthenticatedCheckpoint):
                raise TypeError("previous_checkpoint must be authenticated")
            if previous_checkpoint.log_origin != checkpoint.log_origin:
                raise ValueError("checkpoint log origin changed")
            if checkpoint.tree_size < previous_checkpoint.tree_size:
                raise ValueError("checkpoint tree size rolled back")
            if consistency_proof is None:
                raise ValueError("a consistency proof is required after the first checkpoint")
            from mtc_lab.ca.subtrees import (
                Subtree,
                SubtreeConsistencyProof,
                verify_subtree_consistency_proof,
            )

            if not isinstance(consistency_proof, SubtreeConsistencyProof):
                raise TypeError("consistency_proof must be a SubtreeConsistencyProof")
            previous_subtree = Subtree(
                previous_checkpoint.log_origin,
                0,
                previous_checkpoint.tree_size,
                previous_checkpoint.tree_size,
                previous_checkpoint.root_hash,
            )
            if not verify_subtree_consistency_proof(
                previous_subtree,
                consistency_proof,
                checkpoint.root_hash,
                checkpoint.tree_size,
            ):
                raise ValueError(
                    "checkpoint is inconsistent with the previously authenticated view"
                )

        return AuthenticatedCheckpoint._from_policy(
            checkpoint,
            tuple(authenticated),
            self.policy_name,
        )

    def authenticate_subtree(
        self,
        subtree: object,
        cosignatures: tuple[Cosignature, ...],
        expected_log_origin: bytes,
    ) -> tuple[bytes, ...]:
        """Verify zero-timestamp subtree signatures under this CA and witness policy."""
        from mtc_lab.ca.subtrees import Subtree

        if not isinstance(subtree, Subtree):
            raise TypeError("subtree must be a Subtree")
        if subtree.log_origin != expected_log_origin:
            raise ValueError("subtree has an incorrect log origin")
        if not isinstance(cosignatures, tuple) or not cosignatures:
            raise ValueError("subtree cosignatures must be a non-empty tuple")
        authenticated: list[bytes] = []
        witnesses: set[bytes] = set()
        for signature in cosignatures:
            if not isinstance(signature, Cosignature):
                raise TypeError("cosignatures must contain Cosignature values")
            name = signature.cosigner_name
            if name in authenticated:
                raise ValueError("duplicate subtree cosigner")
            trusted = self._trusted.get(name)
            if trusted is None:
                raise ValueError("subtree contains an unknown cosigner")
            cosigner, provider, public_key = trusted
            if cosigner.role is CosignerRole.CA and cosigner.cosigner_name != self.ca_cosigner_name:
                raise ValueError("unexpected CA subtree cosigner")
            statement = signature.statement
            if (
                signature.signature_algorithm != cosigner.signature_algorithm
                or statement.timestamp != 0
                or statement.log_origin != subtree.log_origin
                or statement.start != subtree.start
                or statement.end != subtree.end
                or statement.subtree_hash != subtree.subtree_hash
            ):
                raise ValueError("subtree signature statement does not match the bundle")
            if not provider.verify(public_key, statement.encode(), signature.signature):
                raise ValueError("invalid subtree cosignature")
            authenticated.append(name)
            if cosigner.role is CosignerRole.WITNESS:
                witnesses.add(name)
        if self.ca_cosigner_name not in authenticated:
            raise ValueError("required CA subtree cosignature is missing")
        if len(witnesses) < self.minimum_witnesses:
            raise ValueError("subtree does not meet the witness quorum")
        return tuple(authenticated)

    def has_witness_quorum(self, cosigner_names: tuple[bytes, ...]) -> bool:
        """Return whether the listed trusted identities meet the witness quorum."""
        return (
            sum(
                name in self._trusted and self._trusted[name][0].role is CosignerRole.WITNESS
                for name in cosigner_names
            )
            >= self.minimum_witnesses
        )
