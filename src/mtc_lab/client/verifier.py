"""Independent, fail-closed verification for standalone prototype bundles."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from mtc_lab.ca.checkpoints import AuthenticatedCheckpoint, CosignerTrustPolicy
from mtc_lab.ca.serialization import deserialize_log_entry
from mtc_lab.ca.subtrees import verify_subtree_consistency_proof, verify_subtree_inclusion_proof
from mtc_lab.client.bundle import StandaloneMTCBundle


@dataclass(frozen=True)
class VerificationReport:
    """Independent result dimensions; no one proof is treated as all trust."""

    entry_integrity: bool
    merkle_inclusion: bool
    checkpoint_authenticity: bool
    subtree_authenticity: bool
    ca_authenticity: bool
    witness_quorum: bool
    checkpoint_consistency: bool
    subtree_checkpoint_consistency: bool
    authenticated_checkpoint: AuthenticatedCheckpoint
    authenticated_subtree_cosigners: tuple[bytes, ...]

    @property
    def certificate_authenticity(self) -> bool:
        """Whether the CA authenticated the included, structurally valid entry."""
        return (
            self.entry_integrity
            and self.merkle_inclusion
            and self.subtree_authenticity
            and self.ca_authenticity
        )

    @property
    def transparency(self) -> bool:
        """Whether a trusted witness quorum authenticated the linked checkpoint view."""
        return self.witness_quorum and self.subtree_checkpoint_consistency


class StandaloneBundleVerifier:
    """Verify evidence without Streamlit, using an explicit cosigner trust policy."""

    def __init__(
        self,
        trust_policy: CosignerTrustPolicy,
        expected_log_origin: bytes,
        *,
        clock=lambda: datetime.now(UTC),
        maximum_future_skew_seconds: int = 300,
    ) -> None:
        if not isinstance(trust_policy, CosignerTrustPolicy):
            raise TypeError("trust_policy must be a CosignerTrustPolicy")
        if not isinstance(expected_log_origin, bytes) or not expected_log_origin:
            raise ValueError("expected_log_origin must be non-empty bytes")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if (
            not isinstance(maximum_future_skew_seconds, int)
            or isinstance(maximum_future_skew_seconds, bool)
            or maximum_future_skew_seconds < 0
        ):
            raise ValueError("maximum_future_skew_seconds must be non-negative")
        self.trust_policy = trust_policy
        self.expected_log_origin = expected_log_origin
        ca_name = trust_policy.ca_cosigner_name
        origin_prefix = ca_name + b".0."
        suffix = (
            expected_log_origin[len(origin_prefix) :]
            if expected_log_origin.startswith(origin_prefix)
            else b""
        )
        if not suffix or not suffix.isdigit() or suffix.startswith(b"0") or int(suffix) > 65535:
            raise ValueError("expected_log_origin does not identify a log under the trusted CA")
        self.clock = clock
        self.maximum_future_skew_seconds = maximum_future_skew_seconds

    def verify(self, bundle: StandaloneMTCBundle | bytes) -> VerificationReport:
        """Verify shape, entry, inclusion, subtree signatures and checkpoint continuity."""
        if isinstance(bundle, bytes):
            bundle = StandaloneMTCBundle.from_bytes(bundle)
        if not isinstance(bundle, StandaloneMTCBundle):
            raise TypeError("bundle must be StandaloneMTCBundle or encoded bundle bytes")

        # Parsing validates the entry model and enforces its canonical prototype codec.
        deserialize_log_entry(bundle.entry_data)
        if bundle.subtree.log_origin != self.expected_log_origin:
            raise ValueError("bundle subtree has an incorrect log origin")
        if bundle.checkpoint.log_origin != self.expected_log_origin:
            raise ValueError("bundle checkpoint has an incorrect log origin")
        if bundle.inclusion_proof.index != bundle.entry_index:
            raise ValueError("inclusion proof index does not match bundle entry index")
        if (
            bundle.inclusion_proof.start != bundle.subtree.start
            or bundle.inclusion_proof.end != bundle.subtree.end
            or bundle.inclusion_proof.tree_size != bundle.subtree.tree_size
        ):
            raise ValueError("inclusion proof range does not match the signed subtree")
        if not verify_subtree_inclusion_proof(
            bundle.entry_data, bundle.inclusion_proof, bundle.subtree
        ):
            raise ValueError("entry inclusion proof is invalid")
        if bundle.checkpoint.tree_size < bundle.subtree.end:
            raise ValueError("signed subtree extends beyond the checkpoint")
        if not verify_subtree_consistency_proof(
            bundle.subtree,
            bundle.subtree_consistency_proof,
            bundle.checkpoint.root_hash,
            bundle.checkpoint.tree_size,
        ):
            raise ValueError("subtree is inconsistent with the checkpoint root")

        now = self.clock()
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise ValueError("verifier clock must return a timezone-aware datetime")
        latest_allowed = int(now.timestamp()) + self.maximum_future_skew_seconds
        timestamped_checkpoints = (bundle.checkpoint,)
        if bundle.previous_checkpoint is not None:
            timestamped_checkpoints += (bundle.previous_checkpoint,)
        for checkpoint in timestamped_checkpoints:
            for signature in checkpoint.cosignatures:
                if signature.statement.timestamp > latest_allowed:
                    raise ValueError("checkpoint timestamp is in the future")

        authenticated_subtree_cosigners = self.trust_policy.authenticate_subtree(
            bundle.subtree,
            bundle.subtree_cosignatures,
            self.expected_log_origin,
        )
        authenticated_checkpoint = self.trust_policy.authenticate(
            bundle.checkpoint,
            self.expected_log_origin,
            previous_checkpoint=(
                self.trust_policy.authenticate(bundle.previous_checkpoint, self.expected_log_origin)
                if bundle.previous_checkpoint is not None
                else None
            ),
            consistency_proof=bundle.checkpoint_consistency_proof,
        )
        return VerificationReport(
            entry_integrity=True,
            merkle_inclusion=True,
            checkpoint_authenticity=True,
            subtree_authenticity=True,
            ca_authenticity=self.trust_policy.ca_cosigner_name in authenticated_subtree_cosigners,
            witness_quorum=self.trust_policy.has_witness_quorum(authenticated_subtree_cosigners),
            checkpoint_consistency=bundle.previous_checkpoint is not None,
            subtree_checkpoint_consistency=True,
            authenticated_checkpoint=authenticated_checkpoint,
            authenticated_subtree_cosigners=authenticated_subtree_cosigners,
        )
