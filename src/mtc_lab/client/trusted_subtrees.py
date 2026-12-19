"""In-memory relying-party trusted subtree configuration from verified references."""

from __future__ import annotations

from dataclasses import dataclass

from mtc_lab.ca.checkpoints import CosignerTrustPolicy, SignedCheckpoint, log_origin_for
from mtc_lab.ca.landmarks import Landmark, find_subtree_intervals
from mtc_lab.ca.subtrees import Subtree, SubtreeConsistencyProof, verify_subtree_consistency_proof


@dataclass(frozen=True, slots=True)
class TrustedSubtree:
    """One trusted active subtree, linked to authenticated reference evidence."""

    ca_id: str
    log_number: int
    log_origin: bytes
    landmark_number: int
    landmark_tree_size: int
    start: int
    end: int
    subtree_hash: bytes
    expiration_time: int
    reference_checkpoint: SignedCheckpoint
    consistency_proof: SubtreeConsistencyProof
    authenticated_cosigners: tuple[bytes, ...]
    trust_policy_name: str

    def __post_init__(self) -> None:
        if not isinstance(self.ca_id, str) or not self.ca_id:
            raise ValueError("ca_id must be non-empty text")
        if (
            not isinstance(self.log_origin, bytes)
            or log_origin_for(self.ca_id, self.log_number) != self.log_origin
        ):
            raise ValueError("trusted subtree has an incorrect CA/log identity")
        if (
            not isinstance(self.expiration_time, int)
            or isinstance(self.expiration_time, bool)
            or self.expiration_time < 0
        ):
            raise ValueError("expiration_time must be a non-negative Unix timestamp")
        if (
            not isinstance(self.landmark_number, int)
            or isinstance(self.landmark_number, bool)
            or self.landmark_number <= 0
        ):
            raise ValueError("trusted landmark number must be positive")
        if not isinstance(self.reference_checkpoint, SignedCheckpoint):
            raise TypeError("reference_checkpoint must be SignedCheckpoint")
        if self.reference_checkpoint.log_origin != self.log_origin:
            raise ValueError("reference checkpoint has a different log origin")
        if self.reference_checkpoint.tree_size < self.landmark_tree_size:
            raise ValueError("reference checkpoint predates the trusted landmark")
        if not isinstance(self.consistency_proof, SubtreeConsistencyProof):
            raise TypeError("consistency_proof must be SubtreeConsistencyProof")
        if (
            self.consistency_proof.log_origin != self.log_origin
            or self.consistency_proof.start != self.start
            or self.consistency_proof.end != self.end
            or self.consistency_proof.tree_size != self.reference_checkpoint.tree_size
        ):
            raise ValueError("consistency proof does not match stored reference evidence")
        if not isinstance(self.authenticated_cosigners, tuple) or not self.authenticated_cosigners:
            raise ValueError("trusted subtree must retain authenticated cosigner identities")
        if not isinstance(self.trust_policy_name, str) or not self.trust_policy_name:
            raise ValueError("trust_policy_name must be non-empty text")
        # Reuse the canonical subtree model for interval and digest validation.
        Subtree(
            self.log_origin,
            self.start,
            self.end,
            self.landmark_tree_size,
            self.subtree_hash,
        )

    def as_subtree(self) -> Subtree:
        return Subtree(
            self.log_origin,
            self.start,
            self.end,
            self.landmark_tree_size,
            self.subtree_hash,
        )


class TrustedSubtreeStore:
    """Memory-only trusted state; incoming evidence cannot add trust entries."""

    def __init__(self, *, maximum_active_landmarks_per_ca: int = 169) -> None:
        if (
            not isinstance(maximum_active_landmarks_per_ca, int)
            or isinstance(maximum_active_landmarks_per_ca, bool)
            or maximum_active_landmarks_per_ca < 1
        ):
            raise ValueError("maximum_active_landmarks_per_ca must be a positive integer")
        self.maximum_active_landmarks_per_ca = maximum_active_landmarks_per_ca
        self._landmarks: dict[tuple[str, bytes, int], tuple[TrustedSubtree, ...]] = {}

    def add_verified_landmark(
        self,
        *,
        ca_id: str,
        log_number: int,
        landmark: Landmark,
        previous_landmark: Landmark,
        subtrees: tuple[Subtree, Subtree],
        reference_checkpoint: SignedCheckpoint,
        consistency_proofs: tuple[SubtreeConsistencyProof, SubtreeConsistencyProof],
        trust_policy: CosignerTrustPolicy,
        now: int,
        maximum_future_skew_seconds: int = 300,
    ) -> tuple[TrustedSubtree, TrustedSubtree]:
        """Validate reference cosignatures and both subtree proofs before storing."""
        if not isinstance(ca_id, str) or not ca_id:
            raise ValueError("ca_id must be non-empty text")
        if not isinstance(trust_policy, CosignerTrustPolicy):
            raise TypeError("trust_policy must be a CosignerTrustPolicy")
        expected_origin = log_origin_for(ca_id, log_number)
        if trust_policy.ca_cosigner_name != expected_origin.rsplit(b".0.", 1)[0]:
            raise ValueError("trust policy CA identity does not match ca_id")
        if not isinstance(landmark, Landmark) or landmark.number == 0:
            raise ValueError("only nonzero landmarks can establish active trusted subtrees")
        if (
            not isinstance(previous_landmark, Landmark)
            or previous_landmark.number + 1 != landmark.number
            or previous_landmark.tree_size >= landmark.tree_size
            or landmark.expiration_time < previous_landmark.expiration_time
        ):
            raise ValueError("previous_landmark is not validly before landmark")
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        if landmark.expiration_time <= now:
            raise ValueError("landmark has expired")
        landmark_key = (ca_id, expected_origin, landmark.number)
        if landmark_key in self._landmarks:
            raise ValueError("landmark is already configured and cannot be replaced")
        active_numbers = {
            (origin, number)
            for (known_ca, origin, number), records in self._landmarks.items()
            if known_ca == ca_id and records[0].expiration_time > now
        }
        if len(active_numbers) >= self.maximum_active_landmarks_per_ca:
            raise ValueError("maximum active landmarks per CA would be exceeded")
        if (
            not isinstance(maximum_future_skew_seconds, int)
            or isinstance(maximum_future_skew_seconds, bool)
            or maximum_future_skew_seconds < 0
        ):
            raise ValueError("maximum_future_skew_seconds must be non-negative")
        if not isinstance(reference_checkpoint, SignedCheckpoint):
            raise TypeError("reference_checkpoint must be SignedCheckpoint")
        if reference_checkpoint.log_origin != expected_origin:
            raise ValueError("reference checkpoint has the wrong log origin")
        if reference_checkpoint.tree_size < landmark.tree_size:
            raise ValueError("reference checkpoint predates the landmark tree size")
        for signature in reference_checkpoint.cosignatures:
            if signature.statement.timestamp > now + maximum_future_skew_seconds:
                raise ValueError("reference checkpoint timestamp is in the future")
        authenticated = trust_policy.authenticate(reference_checkpoint, expected_origin)

        intervals = find_subtree_intervals(previous_landmark.tree_size, landmark.tree_size)
        if not isinstance(subtrees, tuple) or len(subtrees) != 2:
            raise ValueError("exactly two derived landmark subtrees are required")
        if not isinstance(consistency_proofs, tuple) or len(consistency_proofs) != 2:
            raise ValueError("two subtree consistency proofs are required")
        trusted_records: list[TrustedSubtree] = []
        for (start, end), subtree, proof in zip(intervals, subtrees, consistency_proofs):
            if not isinstance(subtree, Subtree) or not isinstance(proof, SubtreeConsistencyProof):
                raise TypeError("subtrees and proofs must use the existing Merkle models")
            if (
                subtree.log_origin != expected_origin
                or subtree.start != start
                or subtree.end != end
                or subtree.tree_size != landmark.tree_size
            ):
                raise ValueError("derived subtree does not match the landmark interval")
            if not verify_subtree_consistency_proof(
                subtree,
                proof,
                reference_checkpoint.root_hash,
                reference_checkpoint.tree_size,
            ):
                raise ValueError("landmark subtree is inconsistent with reference checkpoint")
            trusted_records.append(
                TrustedSubtree(
                    ca_id,
                    log_number,
                    expected_origin,
                    landmark.number,
                    landmark.tree_size,
                    start,
                    end,
                    subtree.subtree_hash,
                    landmark.expiration_time,
                    reference_checkpoint,
                    proof,
                    authenticated.authenticated_cosigners,
                    authenticated.policy_name,
                )
            )

        result = (trusted_records[0], trusted_records[1])
        self._landmarks[landmark_key] = result
        return result

    def get_subtree(
        self,
        ca_id: str,
        log_origin: bytes,
        landmark_number: int,
        start: int,
        end: int,
        *,
        now: int,
    ) -> TrustedSubtree:
        """Retrieve exactly matching active trusted metadata, never evidence data."""
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        key = (ca_id, log_origin, landmark_number)
        records = self._landmarks.get(key)
        if records is None:
            raise KeyError("landmark is not in trusted subtree configuration")
        if records[0].expiration_time <= now:
            raise KeyError("landmark has expired")
        for record in records:
            if record.start == start and record.end == end:
                return record
        raise KeyError("landmark does not contain the requested trusted interval")

    def list_active(self, ca_id: str, *, now: int) -> tuple[TrustedSubtree, ...]:
        """Return active trusted subtrees for a CA in landmark and interval order."""
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        records = [
            item
            for (known_ca, _, _), pair in self._landmarks.items()
            if known_ca == ca_id
            for item in pair
            if item.expiration_time > now
        ]
        return tuple(sorted(records, key=lambda item: (item.landmark_number, item.start)))
