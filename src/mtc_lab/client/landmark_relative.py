"""Landmark-relative evidence construction and independent verification."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from mtc_lab.ca.checkpoints import log_origin_for
from mtc_lab.ca.issuance_log import AppendOnlyIssuanceLog
from mtc_lab.ca.landmarks import LandmarkSequence, derive_landmark_subtrees
from mtc_lab.ca.serialization import deserialize_log_entry, serialize_log_entry
from mtc_lab.ca.subtrees import SubtreeInclusionProof, generate_subtree_inclusion_proof
from mtc_lab.client.trusted_subtrees import TrustedSubtree, TrustedSubtreeStore


class LandmarkUnavailableError(RuntimeError):
    """No allocated landmark covers the requested entry index yet."""


@dataclass(frozen=True, slots=True)
class LandmarkRelativeEvidence:
    """Prototype evidence that references trusted configuration by identifiers only."""

    entry_data: bytes
    entry_index: int
    ca_id: str
    log_number: int
    log_origin: bytes
    landmark_number: int
    inclusion_proof: SubtreeInclusionProof

    def to_bytes(self) -> bytes:
        """Encode this public evidence as canonical prototype JSON."""
        value = {
            "ca_id": self.ca_id,
            "entry_data": base64.b64encode(self.entry_data).decode("ascii"),
            "entry_index": self.entry_index,
            "format": "mtc-lab-landmark-relative-evidence",
            "inclusion_proof": {
                "end": self.inclusion_proof.end,
                "inclusion_path": [
                    base64.b64encode(item).decode("ascii")
                    for item in self.inclusion_proof.inclusion_path
                ],
                "index": self.inclusion_proof.index,
                "log_origin": base64.b64encode(self.inclusion_proof.log_origin).decode("ascii"),
                "start": self.inclusion_proof.start,
                "tree_size": self.inclusion_proof.tree_size,
            },
            "landmark_number": self.landmark_number,
            "log_number": self.log_number,
            "log_origin": base64.b64encode(self.log_origin).decode("ascii"),
            "version": 1,
        }
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        if len(encoded) > 8 * 1024 * 1024:
            raise ValueError("evidence exceeds the 8 MiB prototype limit")
        return encoded

    @classmethod
    def from_bytes(cls, data: bytes) -> LandmarkRelativeEvidence:
        """Parse strict canonical prototype evidence; it carries no trust anchor."""
        if not isinstance(data, bytes) or not data or len(data) > 8 * 1024 * 1024:
            raise ValueError("evidence must be non-empty bytes no larger than 8 MiB")

        def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("evidence contains duplicate JSON keys")
                result[key] = value
            return result

        try:
            value = json.loads(data.decode("ascii"), object_pairs_hook=no_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("evidence must be valid ASCII JSON") from exc
        expected = {
            "ca_id",
            "entry_data",
            "entry_index",
            "format",
            "inclusion_proof",
            "landmark_number",
            "log_number",
            "log_origin",
            "version",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise ValueError("evidence has missing or unknown fields")
        if (
            value["format"] != "mtc-lab-landmark-relative-evidence"
            or not isinstance(value["version"], int)
            or isinstance(value["version"], bool)
            or value["version"] != 1
        ):
            raise ValueError("unsupported landmark-relative evidence format or version")
        proof_value = value["inclusion_proof"]
        proof_fields = {"end", "inclusion_path", "index", "log_origin", "start", "tree_size"}
        if not isinstance(proof_value, dict) or set(proof_value) != proof_fields:
            raise ValueError("inclusion proof has missing or unknown fields")

        def unb64(item: object, field: str) -> bytes:
            if not isinstance(item, str):
                raise ValueError(f"{field} must be base64 text")
            try:
                decoded = base64.b64decode(item, validate=True)
            except (ValueError, base64.binascii.Error) as exc:
                raise ValueError(f"{field} is not valid base64") from exc
            if base64.b64encode(decoded).decode("ascii") != item:
                raise ValueError(f"{field} is not canonical base64")
            return decoded

        path = proof_value["inclusion_path"]
        if not isinstance(path, list):
            raise ValueError("inclusion_path must be a list")
        evidence = cls(
            unb64(value["entry_data"], "entry_data"),
            value["entry_index"],
            value["ca_id"],
            value["log_number"],
            unb64(value["log_origin"], "log_origin"),
            value["landmark_number"],
            SubtreeInclusionProof(
                unb64(proof_value["log_origin"], "inclusion_proof.log_origin"),
                proof_value["start"],
                proof_value["end"],
                proof_value["tree_size"],
                proof_value["index"],
                tuple(unb64(item, "inclusion_path node") for item in path),
            ),
        )
        if evidence.to_bytes() != data:
            raise ValueError("evidence JSON is not canonical")
        return evidence

    def __post_init__(self) -> None:
        if not isinstance(self.entry_data, bytes) or not self.entry_data:
            raise ValueError("entry_data must be non-empty bytes")
        deserialize_log_entry(self.entry_data)
        if not isinstance(self.ca_id, str) or not self.ca_id:
            raise ValueError("ca_id must be non-empty text")
        if (
            not isinstance(self.log_number, int)
            or isinstance(self.log_number, bool)
            or not 1 <= self.log_number <= 65535
        ):
            raise ValueError("log_number must be an integer from 1 through 65,535")
        if (
            not isinstance(self.landmark_number, int)
            or isinstance(self.landmark_number, bool)
            or self.landmark_number <= 0
        ):
            raise ValueError("landmark_number must be a positive integer")
        if self.log_origin != log_origin_for(self.ca_id, self.log_number):
            raise ValueError("log_origin does not match CA identity and log number")
        if (
            not isinstance(self.entry_index, int)
            or isinstance(self.entry_index, bool)
            or self.entry_index < 0
        ):
            raise ValueError("entry_index must be a non-negative integer")
        if not isinstance(self.inclusion_proof, SubtreeInclusionProof):
            raise TypeError("inclusion_proof must be a SubtreeInclusionProof")
        if self.inclusion_proof.index != self.entry_index:
            raise ValueError("inclusion proof index differs from entry_index")


@dataclass(frozen=True, slots=True)
class LandmarkVerificationReport:
    """Successful checks against out-of-band trusted subtree configuration."""

    entry_integrity: bool
    trusted_landmark: bool
    merkle_inclusion: bool
    certificate_authenticity: bool
    trusted_subtree: TrustedSubtree


def construct_landmark_relative_evidence(
    log: AppendOnlyIssuanceLog,
    entry_index: int,
    ca_id: str,
    sequence: LandmarkSequence,
) -> LandmarkRelativeEvidence:
    """Select the lowest landmark strictly after *entry_index* and prove inclusion."""
    if not isinstance(log, AppendOnlyIssuanceLog):
        raise TypeError("log must be an AppendOnlyIssuanceLog")
    if not isinstance(sequence, LandmarkSequence):
        raise TypeError("sequence must be a LandmarkSequence")
    records = log.get_entries_snapshot()
    if (
        not isinstance(entry_index, int)
        or isinstance(entry_index, bool)
        or not 0 <= entry_index < len(records)
    ):
        raise ValueError("entry_index is outside the issuance log")
    log_origin = log_origin_for(ca_id, log.log_number)
    entries = tuple(serialize_log_entry(record.entry) for record in records)
    landmark = next(
        (item for item in sequence.landmarks if item.tree_size > entry_index),
        None,
    )
    if landmark is None:
        raise LandmarkUnavailableError("no allocated landmark covers this entry yet")
    previous = sequence.get(landmark.number - 1)
    subtrees = derive_landmark_subtrees(entries, log_origin, landmark, previous)
    matches = [subtree for subtree in subtrees if subtree.start <= entry_index < subtree.end]
    if len(matches) != 1:
        raise ValueError("landmark partition does not select exactly one subtree for the entry")
    subtree = matches[0]
    proof = generate_subtree_inclusion_proof(entries[: landmark.tree_size], subtree, entry_index)
    return LandmarkRelativeEvidence(
        entries[entry_index],
        entry_index,
        ca_id,
        log.log_number,
        log_origin,
        landmark.number,
        proof,
    )


class LandmarkRelativeVerifier:
    """Validate evidence only against previously authenticated trusted subtrees."""

    def __init__(self, trusted_subtrees: TrustedSubtreeStore) -> None:
        if not isinstance(trusted_subtrees, TrustedSubtreeStore):
            raise TypeError("trusted_subtrees must be a TrustedSubtreeStore")
        self.trusted_subtrees = trusted_subtrees

    def verify(self, evidence: LandmarkRelativeEvidence, *, now: int) -> LandmarkVerificationReport:
        from mtc_lab.ca.subtrees import verify_subtree_inclusion_proof

        if not isinstance(evidence, LandmarkRelativeEvidence):
            raise TypeError("evidence must be LandmarkRelativeEvidence")
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        deserialize_log_entry(evidence.entry_data)
        proof = evidence.inclusion_proof
        if proof.log_origin != evidence.log_origin:
            raise ValueError("inclusion proof has a mismatched log origin")
        if proof.index != evidence.entry_index:
            raise ValueError("inclusion proof index does not match entry index")
        try:
            trusted = self.trusted_subtrees.get_subtree(
                evidence.ca_id,
                evidence.log_origin,
                evidence.landmark_number,
                proof.start,
                proof.end,
                now=now,
            )
        except KeyError as exc:
            raise ValueError("matching active trusted landmark subtree is unavailable") from exc
        if not trusted.start <= evidence.entry_index < trusted.end:
            raise ValueError("entry index is outside the trusted subtree interval")
        if (
            proof.start != trusted.start
            or proof.end != trusted.end
            or proof.tree_size != trusted.landmark_tree_size
        ):
            raise ValueError("inclusion proof does not match the trusted landmark subtree")
        if not verify_subtree_inclusion_proof(evidence.entry_data, proof, trusted.as_subtree()):
            raise ValueError("landmark-relative inclusion proof is invalid")
        return LandmarkVerificationReport(
            entry_integrity=True,
            trusted_landmark=True,
            merkle_inclusion=True,
            certificate_authenticity=True,
            trusted_subtree=trusted,
        )
