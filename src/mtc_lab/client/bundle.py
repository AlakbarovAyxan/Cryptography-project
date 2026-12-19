"""Deterministic prototype JSON encoding for standalone MTC evidence bundles."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from mtc_lab.ca.checkpoints import Cosignature, CosignedSubtree, SignedCheckpoint
from mtc_lab.ca.issuance_log import AppendOnlyIssuanceLog
from mtc_lab.ca.serialization import deserialize_log_entry, serialize_log_entry
from mtc_lab.ca.subtrees import (
    Subtree,
    SubtreeConsistencyProof,
    SubtreeInclusionProof,
    create_subtree,
    generate_subtree_consistency_proof,
    generate_subtree_inclusion_proof,
)

_VERSION = 1
_MAX_BUNDLE_BYTES = 8 * 1024 * 1024


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be base64 text")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError(f"{field} is not valid base64") from exc
    if _b64(decoded) != value:
        raise ValueError(f"{field} is not canonical base64")
    return decoded


def _keys(value: Any, expected: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError(f"{field} has missing or unknown fields")
    return value


def _statement_object(value: CosignedSubtree) -> dict[str, Any]:
    return {
        "cosigner_name": _b64(value.cosigner_name),
        "end": value.end,
        "log_origin": _b64(value.log_origin),
        "start": value.start,
        "subtree_hash": _b64(value.subtree_hash),
        "timestamp": value.timestamp,
    }


def _cosignature_object(value: Cosignature) -> dict[str, Any]:
    return {
        "algorithm": value.signature_algorithm,
        "signature": _b64(value.signature),
        "statement": _statement_object(value.statement),
    }


def _checkpoint_object(value: SignedCheckpoint) -> dict[str, Any]:
    return {
        "cosignatures": [_cosignature_object(item) for item in value.cosignatures],
        "log_origin": _b64(value.log_origin),
        "root_hash": _b64(value.root_hash),
        "tree_size": value.tree_size,
    }


def _subtree_object(value: Subtree) -> dict[str, Any]:
    return {
        "end": value.end,
        "log_origin": _b64(value.log_origin),
        "start": value.start,
        "subtree_hash": _b64(value.subtree_hash),
        "tree_size": value.tree_size,
    }


def _proof_object(value: SubtreeInclusionProof) -> dict[str, Any]:
    return {
        "end": value.end,
        "index": value.index,
        "inclusion_path": [_b64(item) for item in value.inclusion_path],
        "log_origin": _b64(value.log_origin),
        "start": value.start,
        "tree_size": value.tree_size,
    }


def _consistency_object(value: SubtreeConsistencyProof) -> dict[str, Any]:
    return {
        "consistency_path": [_b64(item) for item in value.consistency_path],
        "end": value.end,
        "log_origin": _b64(value.log_origin),
        "start": value.start,
        "tree_size": value.tree_size,
    }


def _parse_cosignature(value: Any) -> Cosignature:
    item = _keys(value, {"algorithm", "signature", "statement"}, "cosignature")
    statement = _keys(
        item["statement"],
        {"cosigner_name", "end", "log_origin", "start", "subtree_hash", "timestamp"},
        "cosignature.statement",
    )
    return Cosignature(
        CosignedSubtree(
            _unb64(statement["cosigner_name"], "cosigner_name"),
            statement["timestamp"],
            _unb64(statement["log_origin"], "log_origin"),
            statement["start"],
            statement["end"],
            _unb64(statement["subtree_hash"], "subtree_hash"),
        ),
        item["algorithm"],
        _unb64(item["signature"], "signature"),
    )


def _parse_checkpoint(value: Any) -> SignedCheckpoint:
    item = _keys(value, {"cosignatures", "log_origin", "root_hash", "tree_size"}, "checkpoint")
    if not isinstance(item["cosignatures"], list):
        raise ValueError("checkpoint.cosignatures must be a list")
    return SignedCheckpoint(
        _unb64(item["log_origin"], "checkpoint.log_origin"),
        item["tree_size"],
        _unb64(item["root_hash"], "checkpoint.root_hash"),
        tuple(_parse_cosignature(signature) for signature in item["cosignatures"]),
    )


@dataclass(frozen=True)
class StandaloneMTCBundle:
    """Evidence for independently checking one logged entry and its checkpoint."""

    entry_data: bytes
    entry_index: int
    subtree: Subtree
    inclusion_proof: SubtreeInclusionProof
    subtree_cosignatures: tuple[Cosignature, ...]
    subtree_consistency_proof: SubtreeConsistencyProof
    checkpoint: SignedCheckpoint
    previous_checkpoint: SignedCheckpoint | None = None
    checkpoint_consistency_proof: SubtreeConsistencyProof | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.entry_data, bytes) or not self.entry_data:
            raise ValueError("entry_data must be non-empty bytes")
        deserialize_log_entry(self.entry_data)
        if (
            not isinstance(self.entry_index, int)
            or isinstance(self.entry_index, bool)
            or self.entry_index < 0
        ):
            raise ValueError("entry_index must be a non-negative integer")
        if not isinstance(self.subtree, Subtree):
            raise TypeError("subtree must be a Subtree")
        if not isinstance(self.inclusion_proof, SubtreeInclusionProof):
            raise TypeError("inclusion_proof must be a SubtreeInclusionProof")
        signatures = tuple(self.subtree_cosignatures)
        if not signatures or any(not isinstance(item, Cosignature) for item in signatures):
            raise ValueError("at least one subtree cosignature is required")
        object.__setattr__(self, "subtree_cosignatures", signatures)
        if not isinstance(self.subtree_consistency_proof, SubtreeConsistencyProof):
            raise TypeError("subtree_consistency_proof must be a SubtreeConsistencyProof")
        if not isinstance(self.checkpoint, SignedCheckpoint):
            raise TypeError("checkpoint must be a SignedCheckpoint")
        if (self.previous_checkpoint is None) != (self.checkpoint_consistency_proof is None):
            raise ValueError(
                "previous_checkpoint and checkpoint consistency proof must appear together"
            )
        if self.previous_checkpoint is not None and not isinstance(
            self.previous_checkpoint, SignedCheckpoint
        ):
            raise TypeError("previous_checkpoint must be a SignedCheckpoint")
        if self.checkpoint_consistency_proof is not None and not isinstance(
            self.checkpoint_consistency_proof, SubtreeConsistencyProof
        ):
            raise TypeError("checkpoint_consistency_proof must be a SubtreeConsistencyProof")

    def to_bytes(self) -> bytes:
        """Serialize to canonical UTF-8 JSON (prototype format, not MTC wire format)."""
        value = {
            "checkpoint": _checkpoint_object(self.checkpoint),
            "checkpoint_consistency_proof": (
                _consistency_object(self.checkpoint_consistency_proof)
                if self.checkpoint_consistency_proof is not None
                else None
            ),
            "entry_data": _b64(self.entry_data),
            "entry_index": self.entry_index,
            "format": "mtc-lab-standalone-bundle",
            "previous_checkpoint": (
                _checkpoint_object(self.previous_checkpoint)
                if self.previous_checkpoint is not None
                else None
            ),
            "subtree": _subtree_object(self.subtree),
            "subtree_consistency_proof": _consistency_object(self.subtree_consistency_proof),
            "subtree_cosignatures": [
                _cosignature_object(item) for item in self.subtree_cosignatures
            ],
            "inclusion_proof": _proof_object(self.inclusion_proof),
            "version": _VERSION,
        }
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
        if len(encoded) > _MAX_BUNDLE_BYTES:
            raise ValueError("bundle exceeds the 8 MiB prototype limit")
        return encoded

    @classmethod
    def from_bytes(cls, data: bytes) -> StandaloneMTCBundle:
        """Parse strict canonical bundle JSON and reject unknown or missing fields."""
        if not isinstance(data, bytes) or not data or len(data) > _MAX_BUNDLE_BYTES:
            raise ValueError("bundle must be non-empty bytes no larger than 8 MiB")

        def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("bundle contains duplicate JSON keys")
                result[key] = value
            return result

        try:
            value = json.loads(data.decode("ascii"), object_pairs_hook=no_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("bundle must be valid ASCII JSON") from exc
        root = _keys(
            value,
            {
                "checkpoint",
                "checkpoint_consistency_proof",
                "entry_data",
                "entry_index",
                "format",
                "previous_checkpoint",
                "subtree",
                "subtree_consistency_proof",
                "subtree_cosignatures",
                "inclusion_proof",
                "version",
            },
            "bundle",
        )
        if (
            root["format"] != "mtc-lab-standalone-bundle"
            or not isinstance(root["version"], int)
            or isinstance(root["version"], bool)
            or root["version"] != _VERSION
        ):
            raise ValueError("unsupported bundle format or version")
        subtree_value = _keys(
            root["subtree"],
            {"end", "log_origin", "start", "subtree_hash", "tree_size"},
            "subtree",
        )
        subtree = Subtree(
            _unb64(subtree_value["log_origin"], "subtree.log_origin"),
            subtree_value["start"],
            subtree_value["end"],
            subtree_value["tree_size"],
            _unb64(subtree_value["subtree_hash"], "subtree.subtree_hash"),
        )
        proof_value = _keys(
            root["inclusion_proof"],
            {"end", "index", "inclusion_path", "log_origin", "start", "tree_size"},
            "inclusion_proof",
        )
        if not isinstance(proof_value["inclusion_path"], list):
            raise ValueError("inclusion_path must be a list")
        inclusion = SubtreeInclusionProof(
            _unb64(proof_value["log_origin"], "inclusion_proof.log_origin"),
            proof_value["start"],
            proof_value["end"],
            proof_value["tree_size"],
            proof_value["index"],
            tuple(_unb64(node, "inclusion_path node") for node in proof_value["inclusion_path"]),
        )

        def parse_consistency(raw: Any, field: str) -> SubtreeConsistencyProof:
            item = _keys(
                raw, {"consistency_path", "end", "log_origin", "start", "tree_size"}, field
            )
            if not isinstance(item["consistency_path"], list):
                raise ValueError(f"{field}.consistency_path must be a list")
            path = tuple(_unb64(node, f"{field} node") for node in item["consistency_path"])
            return SubtreeConsistencyProof(
                _unb64(item["log_origin"], f"{field}.log_origin"),
                item["start"],
                item["end"],
                item["tree_size"],
                path,
            )

        signatures = root["subtree_cosignatures"]
        if not isinstance(signatures, list):
            raise ValueError("subtree_cosignatures must be a list")
        previous = (
            _parse_checkpoint(root["previous_checkpoint"])
            if root["previous_checkpoint"] is not None
            else None
        )
        checkpoint_consistency = (
            parse_consistency(root["checkpoint_consistency_proof"], "checkpoint_consistency_proof")
            if root["checkpoint_consistency_proof"] is not None
            else None
        )
        bundle = cls(
            _unb64(root["entry_data"], "entry_data"),
            root["entry_index"],
            subtree,
            inclusion,
            tuple(_parse_cosignature(sig) for sig in signatures),
            parse_consistency(root["subtree_consistency_proof"], "subtree_consistency_proof"),
            _parse_checkpoint(root["checkpoint"]),
            previous,
            checkpoint_consistency,
        )
        if bundle.to_bytes() != data:
            raise ValueError("bundle JSON is not canonical")
        return bundle


def create_standalone_bundle(
    log: AppendOnlyIssuanceLog,
    entry_index: int,
    subtree_cosignatures: tuple[Cosignature, ...],
    checkpoint: SignedCheckpoint,
    *,
    subtree_start: int = 0,
    subtree_end: int | None = None,
    previous_checkpoint: SignedCheckpoint | None = None,
    checkpoint_consistency_proof: SubtreeConsistencyProof | None = None,
) -> StandaloneMTCBundle:
    """Assemble proof material from a log snapshot and its already-issued signatures."""
    if not isinstance(log, AppendOnlyIssuanceLog):
        raise TypeError("log must be an AppendOnlyIssuanceLog")
    records = log.get_entries_snapshot()
    entries = tuple(serialize_log_entry(record.entry) for record in records)
    if not isinstance(entry_index, int) or isinstance(entry_index, bool):
        raise ValueError("entry_index must be an integer")
    if not 0 <= entry_index < len(entries):
        raise ValueError("entry_index is outside the issuance log")
    if subtree_end is None:
        subtree_end = len(entries)
    if checkpoint.tree_size != len(entries):
        raise ValueError("checkpoint size does not match the captured issuance log")
    subtree = create_subtree(entries, checkpoint.log_origin, subtree_start, subtree_end)
    proof = generate_subtree_inclusion_proof(entries, subtree, entry_index)
    consistency = generate_subtree_consistency_proof(entries, subtree)
    return StandaloneMTCBundle(
        entries[entry_index],
        entry_index,
        subtree,
        proof,
        subtree_cosignatures,
        consistency,
        checkpoint,
        previous_checkpoint,
        checkpoint_consistency_proof,
    )
