"""Benchmark the existing MTC Lab APIs without changing application state."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from mtc_lab.ca import (
    AppendOnlyIssuanceLog,
    CACosigner,
    Cosignature,
    CosignedSubtree,
    CosignerRole,
    CosignerTrustPolicy,
    Landmark,
    LandmarkAllocator,
    LandmarkSequence,
    LogEntryExtension,
    MTCLogEntry,
    MTCLogEntryType,
    SignedCheckpoint,
    TrustedCosigner,
    WitnessCosigner,
    derive_landmark_subtrees,
    generate_subtree_consistency_proof,
    log_origin_for,
    serialize_log_entry,
)
from mtc_lab.ca.subtrees import create_subtree
from mtc_lab.client import (
    LandmarkRelativeEvidence,
    LandmarkRelativeVerifier,
    StandaloneBundleVerifier,
    StandaloneMTCBundle,
    TrustedSubtreeStore,
    construct_landmark_relative_evidence,
    create_standalone_bundle,
)
from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider
from mtc_lab.merkle import MerkleTree, verify_inclusion_proof

_APPROACHES = ("ecdsa_p256", "mldsa44", "standalone_mtc", "landmark_relative_mtc")
_RAW_FIELDS = (
    "run_id",
    "phase",
    "approach",
    "metric",
    "tree_size",
    "repetition",
    "amortization_count",
    "value",
    "unit",
    "status",
    "error",
)


@dataclass(frozen=True, slots=True)
class BenchmarkConfig:
    """Validated, JSON-serializable experiment parameters."""

    repetitions: int = 7
    warmups: int = 2
    tree_sizes: tuple[int, ...] = (100, 1_000, 10_000)
    amortization_counts: tuple[int, ...] = (1, 10, 100)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.repetitions, int)
            or isinstance(self.repetitions, bool)
            or self.repetitions < 1
        ):
            raise ValueError("repetitions must be a positive integer")
        if not isinstance(self.warmups, int) or isinstance(self.warmups, bool) or self.warmups < 0:
            raise ValueError("warmups must be a non-negative integer")
        for field_name, values in (
            ("tree_sizes", self.tree_sizes),
            ("amortization_counts", self.amortization_counts),
        ):
            if not isinstance(values, tuple) or not values:
                raise ValueError(f"{field_name} must be a non-empty tuple")
            if any(
                not isinstance(value, int) or isinstance(value, bool) or value < 1
                for value in values
            ):
                raise ValueError(f"{field_name} must contain positive integers")
            if len(set(values)) != len(values):
                raise ValueError(f"{field_name} values must be unique")
        if tuple(sorted(self.tree_sizes)) != self.tree_sizes:
            raise ValueError("tree_sizes must be in ascending order")

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> BenchmarkConfig:
        expected = {"repetitions", "warmups", "tree_sizes", "amortization_counts"}
        if not isinstance(value, dict) or set(value) != expected:
            raise ValueError("benchmark configuration has missing or unknown fields")
        return cls(
            repetitions=value["repetitions"],
            warmups=value["warmups"],
            tree_sizes=tuple(value["tree_sizes"]),
            amortization_counts=tuple(value["amortization_counts"]),
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "repetitions": self.repetitions,
            "warmups": self.warmups,
            "tree_sizes": list(self.tree_sizes),
            "amortization_counts": list(self.amortization_counts),
        }


@dataclass(frozen=True, slots=True)
class BenchmarkRun:
    run_id: str
    output_directory: Path
    raw_measurements: tuple[dict[str, Any], ...]
    summary: tuple[dict[str, Any], ...]


class _Recorder:
    def __init__(self, run_id: str, config: BenchmarkConfig) -> None:
        self.run_id = run_id
        self.config = config
        self.rows: list[dict[str, Any]] = []

    def add(
        self,
        *,
        phase: str,
        approach: str,
        metric: str,
        tree_size: int | None,
        repetition: int,
        value: float | int | None,
        unit: str,
        status: str = "ok",
        error: str = "",
        amortization_count: int | None = None,
    ) -> None:
        self.rows.append(
            {
                "run_id": self.run_id,
                "phase": phase,
                "approach": approach,
                "metric": metric,
                "tree_size": tree_size,
                "repetition": repetition,
                "amortization_count": amortization_count,
                "value": value,
                "unit": unit,
                "status": status,
                "error": error,
            }
        )

    def timed(
        self,
        *,
        approach: str,
        metric: str,
        tree_size: int | None,
        repetition: int,
        action: Callable[[], Any],
        validator: Callable[[Any], None] | None = None,
        amortization_count: int | None = None,
    ) -> None:
        try:
            start = time.perf_counter_ns()
            result = action()
            elapsed = time.perf_counter_ns() - start
            if validator is not None:
                validator(result)
            self.add(
                phase="measurement",
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                repetition=repetition,
                value=elapsed,
                unit="ns",
                amortization_count=amortization_count,
            )
        except Exception as exc:  # benchmark failures are data, not silently dropped
            self.add(
                phase="measurement",
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                repetition=repetition,
                value=None,
                unit="ns",
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
                amortization_count=amortization_count,
            )

    def warmup(
        self,
        *,
        approach: str,
        metric: str,
        tree_size: int | None,
        index: int,
        action: Callable[[], Any],
        validator: Callable[[Any], None] | None = None,
    ) -> None:
        try:
            result = action()
            if validator is not None:
                validator(result)
            self.add(
                phase="warmup",
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                repetition=index,
                value=None,
                unit="ns",
            )
        except Exception as exc:
            self.add(
                phase="warmup",
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                repetition=index,
                value=None,
                unit="ns",
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
            )

    def repeat(
        self,
        *,
        approach: str,
        metric: str,
        tree_size: int | None,
        action: Callable[[], Any],
        validator: Callable[[Any], None] | None = None,
        amortization_count: int | None = None,
    ) -> None:
        for index in range(self.config.warmups):
            self.warmup(
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                index=index,
                action=action,
                validator=validator,
            )
        for index in range(self.config.repetitions):
            self.timed(
                approach=approach,
                metric=metric,
                tree_size=tree_size,
                repetition=index,
                action=action,
                validator=validator,
                amortization_count=amortization_count,
            )

    def value(
        self,
        *,
        approach: str,
        metric: str,
        tree_size: int | None,
        value: float | int | None,
        unit: str,
        repetition: int = 0,
        status: str = "ok",
        error: str = "",
        amortization_count: int | None = None,
    ) -> None:
        self.add(
            phase="measurement",
            approach=approach,
            metric=metric,
            tree_size=tree_size,
            repetition=repetition,
            value=value,
            unit=unit,
            status=status,
            error=error,
            amortization_count=amortization_count,
        )


def _validate_true(value: Any) -> None:
    if value is not True:
        raise RuntimeError("verification API did not accept benchmark evidence")


def _validate_signature(value: bytes) -> None:
    if not isinstance(value, bytes) or not value:
        raise RuntimeError("signer returned an empty signature")


def _verify_bundle_complete(fixture: _Fixture) -> bool:
    report = fixture.bundle_verifier.verify(fixture.bundle_bytes)
    return report.transparency and report.certificate_authenticity


def _verify_landmark_complete(fixture: _Fixture, verifier: LandmarkRelativeVerifier) -> bool:
    evidence = LandmarkRelativeEvidence.from_bytes(fixture.landmark_evidence_bytes)
    report = verifier.verify(evidence, now=fixture.benchmark_time)
    return report.entry_integrity and report.merkle_inclusion


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _verify_direct_envelope(provider: Any, envelope: bytes) -> bool:
    value = json.loads(envelope.decode("ascii"))
    public_key = provider.load_public_key(
        base64.b64decode(value["public_key_spki_der"], validate=True)
    )
    signature = base64.b64decode(value["signature"], validate=True)
    message = base64.b64decode(value["message"], validate=True)
    return provider.verify(public_key, message, signature)


def _cosignature_payload(signature: Cosignature) -> dict[str, Any]:
    return {
        "algorithm": signature.signature_algorithm,
        "cosigner": _b64(signature.cosigner_name),
        "statement": _b64(signature.statement.encode()),
        "signature": _b64(signature.signature),
    }


def _checkpoint_payload(checkpoint: SignedCheckpoint) -> dict[str, Any]:
    return {
        "log_origin": _b64(checkpoint.log_origin),
        "tree_size": checkpoint.tree_size,
        "root_hash": _b64(checkpoint.root_hash),
        "cosignatures": [_cosignature_payload(item) for item in checkpoint.cosignatures],
    }


def _trust_payload(
    ca: CACosigner,
    ca_provider: MLDSA44Provider,
    ca_pair: Any,
    witness: WitnessCosigner,
    witness_provider: ECDSAP256Provider,
    witness_pair: Any,
) -> bytes:
    value = {
        "ca": {
            "name": _b64(ca.cosigner_name),
            "algorithm": ca_provider.algorithm_name,
            "spki_der": _b64(ca_provider.serialize_public_key(ca_pair.public_key)),
        },
        "witness": {
            "name": _b64(witness.cosigner_name),
            "algorithm": witness_provider.algorithm_name,
            "spki_der": _b64(witness_provider.serialize_public_key(witness_pair.public_key)),
        },
        "minimum_witnesses": 1,
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _trusted_setup_payload(
    ca_id: str,
    log_number: int,
    landmark: Landmark,
    previous_landmark: Landmark,
    checkpoint: SignedCheckpoint,
    subtrees: tuple[Any, Any],
    consistency: tuple[Any, Any],
) -> bytes:
    value = {
        "ca_id": ca_id,
        "log_number": log_number,
        "landmark": {
            "number": landmark.number,
            "tree_size": landmark.tree_size,
            "expiration_time": landmark.expiration_time,
        },
        "previous_landmark": {
            "number": previous_landmark.number,
            "tree_size": previous_landmark.tree_size,
            "expiration_time": previous_landmark.expiration_time,
        },
        "reference_checkpoint": _checkpoint_payload(checkpoint),
        "subtrees": [
            {
                "start": subtree.start,
                "end": subtree.end,
                "tree_size": subtree.tree_size,
                "hash": _b64(subtree.subtree_hash),
                "consistency_proof": {
                    "log_origin": _b64(proof.log_origin),
                    "start": proof.start,
                    "end": proof.end,
                    "tree_size": proof.tree_size,
                    "path": [_b64(node) for node in proof.consistency_path],
                },
            }
            for subtree, proof in zip(subtrees, consistency, strict=True)
        ],
        "format": "mtc-lab-benchmark-trusted-setup-v1",
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _median_and_p95(values: list[float]) -> tuple[float | None, float | None]:
    if not values:
        return None, None
    ordered = sorted(values)
    p95_index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return statistics.median(ordered), ordered[p95_index]


def summarize_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarize measurement samples with median and nearest-rank p95."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        if row["phase"] != "measurement":
            continue
        key = (
            row["approach"],
            row["metric"],
            row["tree_size"],
            row["amortization_count"],
            row["unit"],
        )
        groups.setdefault(key, []).append(row)
    summary = []
    for (approach, metric, tree_size, amortization_count, unit), values in sorted(
        groups.items(), key=lambda item: tuple("" if v is None else str(v) for v in item[0])
    ):
        successful = [
            float(row["value"])
            for row in values
            if row["status"] == "ok" and isinstance(row["value"], (int, float))
        ]
        median, p95 = _median_and_p95(successful)
        summary.append(
            {
                "approach": approach,
                "metric": metric,
                "tree_size": tree_size,
                "amortization_count": amortization_count,
                "unit": unit,
                "median": median,
                "p95": p95,
                "successful_repetitions": len(successful),
                "failed_repetitions": sum(row["status"] == "failed" for row in values),
                "unavailable_repetitions": sum(row["status"] == "unavailable" for row in values),
                "requested_repetitions": len(values),
            }
        )
    return summary


def collect_environment(config: BenchmarkConfig, run_id: str) -> dict[str, Any]:
    """Collect available host and dependency metadata without guessing missing fields."""
    try:
        cryptography_version = version("cryptography")
    except PackageNotFoundError:
        cryptography_version = None
    try:
        streamlit_version = version("streamlit")
    except PackageNotFoundError:
        streamlit_version = None
    try:
        pillow_version = version("Pillow")
    except PackageNotFoundError:
        pillow_version = None
    return {
        "run_id": run_id,
        "started_at_utc": datetime.now(UTC).isoformat(),
        "python_version": sys.version,
        "python_implementation": platform.python_implementation(),
        "operating_system": platform.platform(),
        "cpu": platform.processor() or None,
        "cpu_note": None if platform.processor() else "unavailable",
        "cpu_count_logical": os.cpu_count(),
        "project_version": "0.1.0",
        "git_commit": None,
        "git_commit_note": "unavailable (workspace has no Git metadata)",
        "cryptography_version": cryptography_version,
        "streamlit_version": streamlit_version,
        "pillow_version": pillow_version,
        "configuration": config.to_mapping(),
    }


@dataclass
class _Fixture:
    tree_size: int
    entries: tuple[bytes, ...]
    log: AppendOnlyIssuanceLog
    tree: MerkleTree
    index: int
    ecdsa_provider: ECDSAP256Provider
    ecdsa_pair: Any
    ecdsa_signature: bytes
    mldsa_provider: MLDSA44Provider
    mldsa_pair: Any
    mldsa_signature: bytes
    message: bytes
    ca_provider: MLDSA44Provider
    ca_pair: Any
    ca: CACosigner
    witness_provider: ECDSAP256Provider
    witness_pair: Any
    witness: WitnessCosigner
    policy: CosignerTrustPolicy
    checkpoint: SignedCheckpoint
    bundle: StandaloneMTCBundle
    bundle_bytes: bytes
    bundle_verifier: StandaloneBundleVerifier
    sequence: LandmarkSequence
    landmark: Landmark
    subtrees: tuple[Any, Any]
    consistency: tuple[Any, Any]
    trusted_setup_payload: bytes
    trusted_store: TrustedSubtreeStore
    landmark_evidence: LandmarkRelativeEvidence
    landmark_evidence_bytes: bytes
    landmark_verifier: LandmarkRelativeVerifier
    witness_trust_payload: bytes
    trust_public_key_material_bytes: int
    landmark_setup_signature_bytes: int
    benchmark_time: int


def _fixture(tree_size: int) -> _Fixture:
    ca_id = "55555.1"
    log_number = 1
    origin = log_origin_for(ca_id, log_number)
    log = AppendOnlyIssuanceLog(log_number)
    entries = []
    for index in range(tree_size):
        data = hashlib.sha256(f"mtc-lab-benchmark-entry-{index}".encode()).digest()
        entry = MTCLogEntry(
            MTCLogEntryType.NULL_ENTRY,
            extensions=(LogEntryExtension(1, data),),
        )
        log.append(entry)
        entries.append(serialize_log_entry(entry))
    entries_tuple = tuple(entries)
    tree = MerkleTree(entries_tuple)
    index = tree_size // 2
    message = b"MTC Lab reproducible benchmark authentication challenge v1"

    ecdsa_provider = ECDSAP256Provider()
    ecdsa_pair = ecdsa_provider.generate_key_pair()
    ecdsa_signature = ecdsa_provider.sign(ecdsa_pair, message)
    mldsa_provider = MLDSA44Provider()
    mldsa_pair = mldsa_provider.generate_key_pair()
    mldsa_signature = mldsa_provider.sign(mldsa_pair, message)

    ca_provider = MLDSA44Provider()
    ca_pair = ca_provider.generate_key_pair()
    ca = CACosigner(
        ca_id,
        log,
        ca_provider,
        ca_pair,
        recognized_entry_extension_types=(1,),
    )
    witness_provider = ECDSAP256Provider()
    witness_pair = witness_provider.generate_key_pair()
    ca_name = ca.cosigner_name
    witness = WitnessCosigner(
        "55555.2",
        origin,
        ca_name,
        ca_provider,
        ca_pair.public_key,
        witness_provider,
        witness_pair,
    )
    checkpoint = ca.sign_checkpoint()
    checkpoint = witness.cosign_checkpoint(checkpoint)
    ca_trust = TrustedCosigner(
        ca_name,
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
    policy = CosignerTrustPolicy(ca_name, (ca_trust, witness_trust), minimum_witnesses=1)

    subtree = create_subtree(entries_tuple, origin, 0, tree_size)
    ca_signature = ca.sign_subtree(0, tree_size)
    witness_statement = CosignedSubtree(
        witness.cosigner_name, 0, origin, subtree.start, subtree.end, subtree.subtree_hash
    )
    witness_signature = Cosignature(
        witness_statement,
        witness_provider.algorithm_name,
        witness_provider.sign(witness_pair, witness_statement.encode()),
    )
    bundle = create_standalone_bundle(log, index, (ca_signature, witness_signature), checkpoint)
    bundle_bytes = bundle.to_bytes()
    bundle_verifier = StandaloneBundleVerifier(policy, origin)

    benchmark_time = int(time.time())
    sequence = LandmarkSequence()
    allocator = LandmarkAllocator(
        sequence, maximum_certificate_lifetime=365 * 24 * 60 * 60, time_between_landmarks=1
    )
    landmark = allocator.allocate(tree_size, now=benchmark_time)
    if landmark is None:
        raise RuntimeError("benchmark fixture did not allocate its initial landmark")
    previous = sequence.get(landmark.number - 1)
    subtrees = derive_landmark_subtrees(entries_tuple, origin, landmark, previous)
    consistency = tuple(
        generate_subtree_consistency_proof(entries_tuple, item) for item in subtrees
    )
    trusted_store = TrustedSubtreeStore()
    trusted_store.add_verified_landmark(
        ca_id=ca_id,
        log_number=log_number,
        landmark=landmark,
        previous_landmark=previous,
        subtrees=subtrees,
        reference_checkpoint=checkpoint,
        consistency_proofs=consistency,
        trust_policy=policy,
        now=benchmark_time,
    )
    evidence = construct_landmark_relative_evidence(log, index, ca_id, sequence)
    evidence_bytes = evidence.to_bytes()
    setup_payload = _trusted_setup_payload(
        ca_id, log_number, landmark, previous, checkpoint, subtrees, consistency
    )
    trust_payload = _trust_payload(
        ca, ca_provider, ca_pair, witness, witness_provider, witness_pair
    )
    return _Fixture(
        tree_size,
        entries_tuple,
        log,
        tree,
        index,
        ecdsa_provider,
        ecdsa_pair,
        ecdsa_signature,
        mldsa_provider,
        mldsa_pair,
        mldsa_signature,
        message,
        ca_provider,
        ca_pair,
        ca,
        witness_provider,
        witness_pair,
        witness,
        policy,
        checkpoint,
        bundle,
        bundle_bytes,
        bundle_verifier,
        sequence,
        landmark,
        subtrees,
        consistency,
        setup_payload,
        trusted_store,
        evidence,
        evidence_bytes,
        LandmarkRelativeVerifier(trusted_store),
        trust_payload,
        len(ca_provider.serialize_public_key(ca_pair.public_key))
        + len(witness_provider.serialize_public_key(witness_pair.public_key)),
        sum(len(item.signature) for item in checkpoint.cosignatures),
        benchmark_time,
    )


def _record_repeated_value(
    recorder: _Recorder,
    *,
    approach: str,
    metric: str,
    tree_size: int | None,
    value: int | None,
    unit: str,
    error: str = "",
) -> None:
    for repetition in range(recorder.config.repetitions):
        recorder.value(
            approach=approach,
            metric=metric,
            tree_size=tree_size,
            repetition=repetition,
            value=value,
            unit=unit,
            status="ok" if value is not None else "unavailable",
            error=error,
        )


def _benchmark_crypto(recorder: _Recorder, fixture: _Fixture) -> None:
    message = fixture.message
    for approach, provider, pair, signature in (
        ("ecdsa_p256", fixture.ecdsa_provider, fixture.ecdsa_pair, fixture.ecdsa_signature),
        ("mldsa44", fixture.mldsa_provider, fixture.mldsa_pair, fixture.mldsa_signature),
    ):
        public_der = provider.serialize_public_key(pair.public_key)
        _record_repeated_value(
            recorder,
            approach=approach,
            metric="public_key_size_bytes",
            tree_size=fixture.tree_size,
            value=len(public_der),
            unit="bytes",
        )

        def direct_envelope(sample_signature: bytes) -> bytes:
            return json.dumps(
                {
                    "algorithm": provider.algorithm_name,
                    "message": _b64(message),
                    "public_key_spki_der": _b64(public_der),
                    "signature": _b64(sample_signature),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")

        envelope = direct_envelope(signature)
        _record_repeated_value(
            recorder,
            approach=approach,
            metric="private_key_serialized_size_bytes",
            tree_size=fixture.tree_size,
            value=None,
            unit="bytes",
            error="not exposed by the provider API; secret key material is not serialized",
        )
        _record_repeated_value(
            recorder,
            approach=approach,
            metric="external_trust_anchor_public_key_bytes",
            tree_size=fixture.tree_size,
            value=0,
            unit="bytes",
            error="public key is included in the direct authentication envelope",
        )
        recorder.repeat(
            approach=approach,
            metric="signing_time_ns",
            tree_size=fixture.tree_size,
            action=lambda p=provider, k=pair: p.sign(k, message),
            validator=_validate_signature,
        )
        recorder.repeat(
            approach=approach,
            metric="verification_time_ns",
            tree_size=fixture.tree_size,
            action=lambda p=provider, data=envelope: _verify_direct_envelope(p, data),
            validator=_validate_true,
        )
        for repetition in range(recorder.config.repetitions):
            try:
                sampled_signature = provider.sign(pair, message)
                recorder.value(
                    approach=approach,
                    metric="signature_size_bytes",
                    tree_size=fixture.tree_size,
                    repetition=repetition,
                    value=len(sampled_signature),
                    unit="bytes",
                )
                sampled_payload = direct_envelope(sampled_signature)
                recorder.value(
                    approach=approach,
                    metric="complete_authentication_payload_bytes",
                    tree_size=fixture.tree_size,
                    repetition=repetition,
                    value=len(sampled_payload),
                    unit="bytes",
                )
            except Exception as exc:
                for metric in ("signature_size_bytes", "complete_authentication_payload_bytes"):
                    recorder.value(
                        approach=approach,
                        metric=metric,
                        tree_size=fixture.tree_size,
                        repetition=repetition,
                        value=None,
                        unit="bytes",
                        status="failed",
                        error=f"{type(exc).__name__}: {exc}",
                    )

    _record_repeated_value(
        recorder,
        approach="standalone_mtc",
        metric="public_key_size_bytes",
        tree_size=fixture.tree_size,
        value=fixture.trust_public_key_material_bytes,
        unit="bytes",
    )
    _record_repeated_value(
        recorder,
        approach="standalone_mtc",
        metric="private_key_serialized_size_bytes",
        tree_size=fixture.tree_size,
        value=None,
        unit="bytes",
        error="not exposed by the provider API; secret key material is not serialized",
    )
    _record_repeated_value(
        recorder,
        approach="standalone_mtc",
        metric="external_trust_anchor_public_key_bytes",
        tree_size=fixture.tree_size,
        value=len(fixture.witness_trust_payload),
        unit="bytes",
    )
    for repetition in range(recorder.config.repetitions):
        try:
            subtree_cosignatures = []
            for existing in fixture.bundle.subtree_cosignatures:
                if existing.cosigner_name == fixture.ca.cosigner_name:
                    provider, key_pair = fixture.ca_provider, fixture.ca_pair
                else:
                    provider, key_pair = fixture.witness_provider, fixture.witness_pair
                signature = provider.sign(key_pair, existing.statement.encode())
                subtree_cosignatures.append(
                    Cosignature(existing.statement, provider.algorithm_name, signature)
                )
            checkpoint_cosignatures = []
            for existing in fixture.checkpoint.cosignatures:
                if existing.cosigner_name == fixture.ca.cosigner_name:
                    provider, key_pair = fixture.ca_provider, fixture.ca_pair
                else:
                    provider, key_pair = fixture.witness_provider, fixture.witness_pair
                signature = provider.sign(key_pair, existing.statement.encode())
                checkpoint_cosignatures.append(
                    Cosignature(existing.statement, provider.algorithm_name, signature)
                )
            checkpoint = SignedCheckpoint(
                fixture.checkpoint.log_origin,
                fixture.checkpoint.tree_size,
                fixture.checkpoint.root_hash,
                tuple(checkpoint_cosignatures),
            )
            sampled_bundle = replace(
                fixture.bundle,
                subtree_cosignatures=tuple(subtree_cosignatures),
                checkpoint=checkpoint,
            )
            encoded = sampled_bundle.to_bytes()
            signature_bytes = sum(len(item.signature) for item in subtree_cosignatures)
            signature_bytes += sum(len(item.signature) for item in checkpoint_cosignatures)
            for metric, value in (
                ("signature_size_bytes", signature_bytes),
                ("evidence_payload_bytes", len(encoded)),
                (
                    "complete_authentication_payload_bytes",
                    len(encoded) + len(fixture.witness_trust_payload),
                ),
            ):
                recorder.value(
                    approach="standalone_mtc",
                    metric=metric,
                    tree_size=fixture.tree_size,
                    repetition=repetition,
                    value=value,
                    unit="bytes",
                )
        except Exception as exc:
            for metric in (
                "signature_size_bytes",
                "evidence_payload_bytes",
                "complete_authentication_payload_bytes",
            ):
                recorder.value(
                    approach="standalone_mtc",
                    metric=metric,
                    tree_size=fixture.tree_size,
                    repetition=repetition,
                    value=None,
                    unit="bytes",
                    status="failed",
                    error=f"{type(exc).__name__}: {exc}",
                )

    ca_statement = fixture.bundle.subtree_cosignatures[0].statement
    witness_statement = fixture.bundle.subtree_cosignatures[1].statement

    def mtc_sign() -> tuple[bytes, bytes]:
        return (
            fixture.ca_provider.sign(fixture.ca_pair, ca_statement.encode()),
            fixture.witness_provider.sign(fixture.witness_pair, witness_statement.encode()),
        )

    recorder.repeat(
        approach="standalone_mtc",
        metric="evidence_signing_time_ns",
        tree_size=fixture.tree_size,
        action=mtc_sign,
        validator=lambda pair: (
            _validate_signature(pair[0]),
            _validate_signature(pair[1]),
        ),
    )
    ca_checkpoint_statement = next(
        item.statement
        for item in fixture.checkpoint.cosignatures
        if item.cosigner_name == fixture.ca.cosigner_name
    )
    witness_checkpoint_statement = next(
        item.statement
        for item in fixture.checkpoint.cosignatures
        if item.cosigner_name == fixture.witness.cosigner_name
    )

    def checkpoint_sign() -> tuple[bytes, bytes]:
        return (
            fixture.ca_provider.sign(fixture.ca_pair, ca_checkpoint_statement.encode()),
            fixture.witness_provider.sign(
                fixture.witness_pair, witness_checkpoint_statement.encode()
            ),
        )

    recorder.repeat(
        approach="standalone_mtc",
        metric="checkpoint_signing_time_ns",
        tree_size=fixture.tree_size,
        action=checkpoint_sign,
        validator=lambda signatures: (
            _validate_signature(signatures[0]),
            _validate_signature(signatures[1]),
        ),
    )
    recorder.repeat(
        approach="standalone_mtc",
        metric="verification_time_ns",
        tree_size=fixture.tree_size,
        action=lambda: _verify_bundle_complete(fixture),
        validator=_validate_true,
    )

    lr_payload = len(fixture.landmark_evidence_bytes)
    total_setup = len(fixture.trusted_setup_payload) + len(fixture.witness_trust_payload)
    lr_signature_total = fixture.landmark_setup_signature_bytes
    for metric, value, unit in (
        ("public_key_size_bytes", fixture.trust_public_key_material_bytes, "bytes"),
        ("signature_size_bytes", 0, "bytes"),
        ("checkpoint_signature_bytes_in_trusted_setup", lr_signature_total, "bytes"),
        ("evidence_payload_bytes", lr_payload, "bytes"),
        ("trusted_subtree_setup_payload_bytes", len(fixture.trusted_setup_payload), "bytes"),
        ("external_trust_anchor_public_key_bytes", len(fixture.witness_trust_payload), "bytes"),
        ("complete_authentication_payload_bytes", lr_payload + total_setup, "bytes"),
    ):
        _record_repeated_value(
            recorder,
            approach="landmark_relative_mtc",
            metric=metric,
            tree_size=fixture.tree_size,
            value=value,
            unit=unit,
            error=(
                "no signature is carried in landmark-relative evidence; the trusted setup "
                "contains signed checkpoint evidence"
                if metric == "signature_size_bytes"
                else ""
            ),
        )
    _record_repeated_value(
        recorder,
        approach="landmark_relative_mtc",
        metric="private_key_serialized_size_bytes",
        tree_size=fixture.tree_size,
        value=None,
        unit="bytes",
        error="not exposed by the provider API; secret key material is not serialized",
    )
    recorder.repeat(
        approach="landmark_relative_mtc",
        metric="warm_verification_time_ns",
        tree_size=fixture.tree_size,
        action=lambda: _verify_landmark_complete(fixture, fixture.landmark_verifier),
        validator=_validate_true,
    )


def _benchmark_merkle(recorder: _Recorder, fixture: _Fixture) -> None:
    proof = fixture.tree.inclusion_proof(fixture.index)
    proof_size = 32 * len(proof.inclusion_path)
    _record_repeated_value(
        recorder,
        approach="merkle_tree",
        metric="inclusion_proof_size_bytes",
        tree_size=fixture.tree_size,
        value=proof_size,
        unit="bytes",
    )
    recorder.repeat(
        approach="merkle_tree",
        metric="proof_generation_time_ns",
        tree_size=fixture.tree_size,
        action=lambda: fixture.tree.inclusion_proof(fixture.index),
    )
    recorder.repeat(
        approach="merkle_tree",
        metric="proof_verification_time_ns",
        tree_size=fixture.tree_size,
        action=lambda: verify_inclusion_proof(
            fixture.entries[fixture.index], proof, fixture.tree.root_hash
        ),
        validator=_validate_true,
    )


def _benchmark_landmarks(recorder: _Recorder, fixture: _Fixture) -> None:
    allocators = []
    for repetition in range(recorder.config.warmups + recorder.config.repetitions):
        sequence = LandmarkSequence()
        allocator = LandmarkAllocator(
            sequence,
            maximum_certificate_lifetime=365 * 24 * 60 * 60,
            time_between_landmarks=1,
        )
        allocators.append((sequence, allocator, fixture.benchmark_time + repetition + 1))
    for index in range(recorder.config.warmups):
        sequence, allocator, now = allocators[index]
        recorder.warmup(
            approach="landmark_relative_mtc",
            metric="landmark_allocation_time_ns",
            tree_size=fixture.tree_size,
            index=index,
            action=lambda a=allocator, ts=now: a.allocate(fixture.tree_size, now=ts),
        )
    for index in range(recorder.config.repetitions):
        sequence, allocator, now = allocators[recorder.config.warmups + index]
        recorder.timed(
            approach="landmark_relative_mtc",
            metric="landmark_allocation_time_ns",
            tree_size=fixture.tree_size,
            repetition=index,
            action=lambda a=allocator, ts=now: a.allocate(fixture.tree_size, now=ts),
            validator=lambda landmark: (
                None
                if landmark is not None
                else (_ for _ in ()).throw(RuntimeError("allocator did not produce a landmark"))
            ),
        )

    def prepare() -> tuple[Any, Any]:
        landmark = fixture.landmark
        previous = fixture.sequence.get(landmark.number - 1)
        subtrees = derive_landmark_subtrees(
            fixture.entries, fixture.checkpoint.log_origin, landmark, previous
        )
        proofs = tuple(
            generate_subtree_consistency_proof(fixture.entries, item) for item in subtrees
        )
        return subtrees, proofs

    recorder.repeat(
        approach="landmark_relative_mtc",
        metric="landmark_distribution_preparation_time_ns",
        tree_size=fixture.tree_size,
        action=prepare,
    )

    stores = [
        TrustedSubtreeStore() for _ in range(recorder.config.warmups + recorder.config.repetitions)
    ]

    def install(store: TrustedSubtreeStore) -> tuple[Any, Any]:
        trusted = store.add_verified_landmark(
            ca_id="55555.1",
            log_number=1,
            landmark=fixture.landmark,
            previous_landmark=fixture.sequence.get(fixture.landmark.number - 1),
            subtrees=fixture.subtrees,
            reference_checkpoint=fixture.checkpoint,
            consistency_proofs=fixture.consistency,
            trust_policy=fixture.policy,
            now=fixture.benchmark_time,
        )
        return trusted

    def cold_verify(store: TrustedSubtreeStore) -> bool:
        install(store)
        return _verify_landmark_complete(fixture, LandmarkRelativeVerifier(store))

    for index in range(recorder.config.warmups):
        recorder.warmup(
            approach="landmark_relative_mtc",
            metric="trusted_subtree_setup_time_ns",
            tree_size=fixture.tree_size,
            index=index,
            action=lambda s=stores[index]: install(s),
        )
        recorder.warmup(
            approach="landmark_relative_mtc",
            metric="cold_verification_time_ns",
            tree_size=fixture.tree_size,
            index=index,
            action=lambda s=TrustedSubtreeStore(): cold_verify(s),
            validator=_validate_true,
        )
    for index in range(recorder.config.repetitions):
        store = stores[recorder.config.warmups + index]
        recorder.timed(
            approach="landmark_relative_mtc",
            metric="trusted_subtree_setup_time_ns",
            tree_size=fixture.tree_size,
            repetition=index,
            action=lambda s=store: install(s),
        )
        cold_store = TrustedSubtreeStore()
        recorder.timed(
            approach="landmark_relative_mtc",
            metric="cold_verification_time_ns",
            tree_size=fixture.tree_size,
            repetition=index,
            action=lambda s=cold_store: cold_verify(s),
            validator=_validate_true,
        )

    setup_samples = [
        float(row["value"])
        for row in recorder.rows
        if row["phase"] == "measurement"
        and row["approach"] == "landmark_relative_mtc"
        and row["metric"] == "trusted_subtree_setup_time_ns"
        and row["tree_size"] == fixture.tree_size
        and row["status"] == "ok"
    ]
    warm_samples = [
        float(row["value"])
        for row in recorder.rows
        if row["phase"] == "measurement"
        and row["approach"] == "landmark_relative_mtc"
        and row["metric"] == "warm_verification_time_ns"
        and row["tree_size"] == fixture.tree_size
        and row["status"] == "ok"
    ]
    setup_payload = len(fixture.trusted_setup_payload) + len(fixture.witness_trust_payload)
    evidence_payload = len(fixture.landmark_evidence.to_bytes())
    sample_count = min(len(setup_samples), len(warm_samples))
    if sample_count:
        for count in recorder.config.amortization_counts:
            for repetition in range(sample_count):
                recorder.value(
                    approach="landmark_relative_mtc",
                    metric="amortized_verification_time_ns",
                    tree_size=fixture.tree_size,
                    value=setup_samples[repetition] / count + warm_samples[repetition],
                    unit="ns per verification",
                    repetition=repetition,
                    amortization_count=count,
                )
                recorder.value(
                    approach="landmark_relative_mtc",
                    metric="amortized_authentication_payload_bytes",
                    tree_size=fixture.tree_size,
                    value=setup_payload / count + evidence_payload,
                    unit="bytes per verification",
                    repetition=repetition,
                    amortization_count=count,
                )
    else:
        for count in recorder.config.amortization_counts:
            recorder.value(
                approach="landmark_relative_mtc",
                metric="amortized_verification_time_ns",
                tree_size=fixture.tree_size,
                value=None,
                unit="ns per verification",
                repetition=0,
                status="unavailable",
                error="setup or warm verification did not produce successful samples",
                amortization_count=count,
            )


def _write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=_RAW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def run_benchmarks(
    config: BenchmarkConfig = BenchmarkConfig(),
    *,
    output_root: str | Path = "data/benchmarks",
    run_id: str | None = None,
) -> BenchmarkRun:
    """Run reproducible measurements and save raw data, summaries, metadata, config, plots."""
    if not isinstance(config, BenchmarkConfig):
        raise TypeError("config must be a BenchmarkConfig")
    identifier = run_id or (
        datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    )
    if not identifier or any(
        char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
        for char in identifier
    ):
        raise ValueError("run_id may contain only letters, numbers, hyphens, and underscores")
    output_directory = Path(output_root) / f"run-{identifier}"
    output_directory.mkdir(parents=True, exist_ok=False)
    (output_directory / "graphs").mkdir()
    (output_directory / "config.json").write_text(
        json.dumps(config.to_mapping(), indent=2) + "\n", encoding="utf-8"
    )
    (output_directory / "environment.json").write_text(
        json.dumps(collect_environment(config, identifier), indent=2) + "\n", encoding="utf-8"
    )
    recorder = _Recorder(identifier, config)

    fixtures: list[_Fixture] = []
    for size in config.tree_sizes:
        try:
            fixture = _fixture(size)
            fixtures.append(fixture)
            _benchmark_crypto(recorder, fixture)
            _benchmark_merkle(recorder, fixture)
            _benchmark_landmarks(recorder, fixture)
        except Exception as exc:
            recorder.value(
                approach="benchmark_infrastructure",
                metric="fixture_or_benchmark_failure",
                tree_size=size,
                value=None,
                unit="error",
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
            )

    summary = summarize_rows(recorder.rows)
    _write_rows(output_directory / "raw_measurements.csv", recorder.rows)
    (output_directory / "summary.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    from mtc_lab.benchmarks.plots import generate_graphs

    generate_graphs(recorder.rows, output_directory / "graphs")
    return BenchmarkRun(identifier, output_directory, tuple(recorder.rows), tuple(summary))
