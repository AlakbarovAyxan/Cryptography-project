"""Application-facing orchestration for the Streamlit educational interface."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

from mtc_lab.ca import (
    AppendOnlyIssuanceLog,
    CACosigner,
    CertificateValidity,
    Cosignature,
    CosignedSubtree,
    CosignerRole,
    CosignerTrustPolicy,
    Landmark,
    LandmarkAllocator,
    LandmarkSequence,
    MTCLogEntry,
    MTCLogEntryType,
    SignedCheckpoint,
    TBSCertificateLogEntry,
    TrustedCosigner,
    WitnessCosigner,
    derive_landmark_subtrees,
    generate_subtree_consistency_proof,
    hash_subject_public_key_info,
    log_origin_for,
    serialize_log_entry,
)
from mtc_lab.ca.subtrees import Subtree, verify_subtree_consistency_proof
from mtc_lab.client import (
    LandmarkRelativeVerifier,
    StandaloneBundleVerifier,
    StandaloneMTCBundle,
    TrustedSubtreeStore,
    construct_landmark_relative_evidence,
    create_standalone_bundle,
)
from mtc_lab.crypto import ECDSAP256Provider, MLDSA44Provider

CA_ID = "55555.1"
LOG_NUMBER = 1
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
MAX_CERTIFICATE_LIFETIME = 365 * 24 * 60 * 60
LANDMARK_INTERVAL = 24 * 60 * 60


def _der_sequence_children(data: bytes) -> list[bytes]:
    """Return direct children of a DER SEQUENCE for extracting SPKI algorithm ID."""
    if not data or data[0] != 0x30:
        raise ValueError("expected DER sequence")

    def read_length(offset: int) -> tuple[int, int]:
        first = data[offset]
        offset += 1
        if first < 0x80:
            return first, offset
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        return int.from_bytes(data[offset : offset + count], "big"), offset + count

    total, offset = read_length(1)
    end = offset + total
    if end != len(data):
        raise ValueError("invalid DER sequence length")
    children = []
    while offset < end:
        start = offset
        offset += 1
        length, offset = read_length(offset)
        offset += length
        if offset > end:
            raise ValueError("truncated DER child")
        children.append(data[start:offset])
    return children


@dataclass
class DemoLabState:
    """Session-local demo resources; private signing handles stay server-side."""

    log: AppendOnlyIssuanceLog
    ca_provider: MLDSA44Provider
    ca_key_pair: Any = field(repr=False)
    ca_cosigner: CACosigner = field(repr=False)
    witness_provider: ECDSAP256Provider = field(repr=False)
    witness_key_pair: Any = field(repr=False)
    witness: WitnessCosigner = field(repr=False)
    trust_policy: CosignerTrustPolicy = field(repr=False)
    sequence: LandmarkSequence = field(default_factory=LandmarkSequence)
    allocator: LandmarkAllocator = field(init=False, repr=False)
    trusted_subtrees: TrustedSubtreeStore = field(default_factory=TrustedSubtreeStore)
    checkpoint: SignedCheckpoint | None = None
    previous_checkpoint: SignedCheckpoint | None = None
    checkpoint_consistency: Any = None
    labels: dict[int, str] = field(default_factory=dict)
    last_bundle: bytes | None = None

    def __post_init__(self) -> None:
        self.allocator = LandmarkAllocator(
            self.sequence,
            maximum_certificate_lifetime=MAX_CERTIFICATE_LIFETIME,
            time_between_landmarks=LANDMARK_INTERVAL,
        )


def create_demo_state() -> DemoLabState:
    """Create isolated in-memory CA and witness state for one app session."""
    log = AppendOnlyIssuanceLog(log_number=LOG_NUMBER)
    ca_provider = MLDSA44Provider()
    ca_key_pair = ca_provider.generate_key_pair()
    ca_cosigner = CACosigner(CA_ID, log, ca_provider, ca_key_pair)
    witness_provider = ECDSAP256Provider()
    witness_key_pair = witness_provider.generate_key_pair()
    origin = log_origin_for(CA_ID, LOG_NUMBER)
    witness = WitnessCosigner(
        "55555.2",
        origin,
        ca_cosigner.cosigner_name,
        ca_provider,
        ca_key_pair.public_key,
        witness_provider,
        witness_key_pair,
    )
    ca_trust = TrustedCosigner(
        ca_cosigner.cosigner_name,
        ca_provider.algorithm_name,
        ca_provider.serialize_public_key(ca_key_pair.public_key),
        CosignerRole.CA,
    )
    witness_trust = TrustedCosigner(
        witness.cosigner_name,
        witness_provider.algorithm_name,
        witness_provider.serialize_public_key(witness_key_pair.public_key),
        CosignerRole.WITNESS,
    )
    policy = CosignerTrustPolicy(
        ca_cosigner.cosigner_name,
        (ca_trust, witness_trust),
        minimum_witnesses=1,
        policy_name="MTC Lab demo: CA plus one in-memory witness",
    )
    return DemoLabState(
        log,
        ca_provider,
        ca_key_pair,
        ca_cosigner,
        witness_provider,
        witness_key_pair,
        witness,
        policy,
    )


def get_demo_state(session_state: Any) -> DemoLabState:
    """Get or initialize the current Streamlit session's isolated lab state."""
    if "mtc_lab_state" not in session_state:
        session_state["mtc_lab_state"] = create_demo_state()
    return session_state["mtc_lab_state"]


def _serialized_entries(state: DemoLabState) -> tuple[bytes, ...]:
    return tuple(serialize_log_entry(record.entry) for record in state.log.get_entries_snapshot())


def refresh_checkpoint(state: DemoLabState) -> SignedCheckpoint:
    """Sign and witness-cosign the current log, proving continuity when needed."""
    if state.checkpoint is not None and state.checkpoint.tree_size == state.log.get_tree_size():
        return state.checkpoint
    previous = state.checkpoint
    checkpoint = state.ca_cosigner.sign_checkpoint()
    consistency = None
    if previous is not None:
        old_tree = Subtree(
            previous.log_origin,
            0,
            previous.tree_size,
            previous.tree_size,
            previous.root_hash,
        )
        consistency = generate_subtree_consistency_proof(_serialized_entries(state), old_tree)
    checkpoint = state.witness.cosign_checkpoint(checkpoint, consistency)
    state.previous_checkpoint = previous
    state.checkpoint_consistency = consistency
    state.checkpoint = checkpoint
    return checkpoint


def issue_demo_certificate(state: DemoLabState, common_name: str) -> int:
    """Append a certificate-related TBS entry; this does not create an X.509 cert."""
    normalized_name = " ".join(common_name.split())
    if not normalized_name or len(normalized_name) > 200:
        raise ValueError("Enter a name between 1 and 200 characters")
    subject_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, normalized_name)])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MTC Lab Demo CA")])
    subject_provider = MLDSA44Provider()
    subject_keys = subject_provider.generate_key_pair()
    spki = subject_provider.serialize_public_key(subject_keys.public_key)
    algorithm_identifier, _ = _der_sequence_children(spki)
    now = datetime.now(UTC).replace(microsecond=0)
    tbs = TBSCertificateLogEntry(
        version=2,
        issuer=issuer_name.public_bytes(),
        validity=CertificateValidity(now, now + timedelta(days=365)),
        subject=subject_name.public_bytes(),
        subject_public_key_algorithm=algorithm_identifier,
        subject_public_key_info_hash=hash_subject_public_key_info(spki),
    )
    record = state.log.append(
        MTCLogEntry(MTCLogEntryType.TBS_CERT_ENTRY, tbs_certificate_log_entry=tbs)
    )
    state.labels[record.index] = normalized_name
    refresh_checkpoint(state)
    return record.index


def create_bundle(state: DemoLabState, entry_index: int) -> bytes:
    """Create public standalone evidence, CA and witness authenticated."""
    checkpoint = refresh_checkpoint(state)
    ca_signature = state.ca_cosigner.sign_subtree(0, checkpoint.tree_size)
    from mtc_lab.ca.subtrees import create_subtree

    full_subtree = create_subtree(
        _serialized_entries(state), checkpoint.log_origin, 0, checkpoint.tree_size
    )
    consistency = generate_subtree_consistency_proof(_serialized_entries(state), full_subtree)
    if not verify_subtree_consistency_proof(
        full_subtree, consistency, checkpoint.root_hash, checkpoint.tree_size
    ):
        raise ValueError("Subtree consistency could not be established")
    witness_statement = CosignedSubtree(
        state.witness.cosigner_name,
        0,
        checkpoint.log_origin,
        full_subtree.start,
        full_subtree.end,
        full_subtree.subtree_hash,
    )
    witness_signature = Cosignature(
        witness_statement,
        state.witness_provider.algorithm_name,
        state.witness_provider.sign(state.witness_key_pair, witness_statement.encode()),
    )
    bundle = create_standalone_bundle(
        state.log,
        entry_index,
        (ca_signature, witness_signature),
        checkpoint,
        previous_checkpoint=state.previous_checkpoint,
        checkpoint_consistency_proof=state.checkpoint_consistency,
    )
    encoded = bundle.to_bytes()
    state.last_bundle = encoded
    return encoded


def standalone_verifier(state: DemoLabState) -> StandaloneBundleVerifier:
    return StandaloneBundleVerifier(state.trust_policy, log_origin_for(CA_ID, LOG_NUMBER))


def verify_standalone(state: DemoLabState, data: bytes):
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("Upload exceeds the 8 MiB limit")
    return standalone_verifier(state).verify(data)


def allocate_landmark(state: DemoLabState, *, now: int | None = None) -> Landmark | None:
    """Allocate an immutable landmark and trust its two verified subtrees."""
    timestamp = int(time.time()) if now is None else now
    checkpoint = refresh_checkpoint(state)
    landmark = state.allocator.allocate(state.log.get_tree_size(), now=timestamp)
    if landmark is None:
        return None
    previous = state.sequence.get(landmark.number - 1)
    subtrees = derive_landmark_subtrees(
        _serialized_entries(state), checkpoint.log_origin, landmark, previous
    )
    proofs = tuple(
        generate_subtree_consistency_proof(_serialized_entries(state), subtree)
        for subtree in subtrees
    )
    state.trusted_subtrees.add_verified_landmark(
        ca_id=CA_ID,
        log_number=LOG_NUMBER,
        landmark=landmark,
        previous_landmark=previous,
        subtrees=subtrees,
        reference_checkpoint=checkpoint,
        consistency_proofs=proofs,
        trust_policy=state.trust_policy,
        now=timestamp,
    )
    return landmark


def make_landmark_evidence(state: DemoLabState, entry_index: int):
    return construct_landmark_relative_evidence(state.log, entry_index, CA_ID, state.sequence)


def verify_landmark_evidence(state: DemoLabState, evidence, *, now: int | None = None):
    return LandmarkRelativeVerifier(state.trusted_subtrees).verify(
        evidence, now=int(time.time()) if now is None else now
    )


def decode_standalone(data: bytes) -> StandaloneMTCBundle:
    if not isinstance(data, bytes) or len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("Upload must be no larger than 8 MiB")
    return StandaloneMTCBundle.from_bytes(data)
