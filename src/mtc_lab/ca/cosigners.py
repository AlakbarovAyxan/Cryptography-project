"""CA and witness cosigners for complete MTC log subtrees."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from threading import RLock
from time import time

from mtc_lab.ca.checkpoints import (
    Cosignature,
    CosignedSubtree,
    SignedCheckpoint,
    log_origin_for,
    trust_anchor_name,
)
from mtc_lab.ca.issuance_log import AppendOnlyIssuanceLog
from mtc_lab.ca.models import MTCLogEntryType
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.ca.subtrees import (
    Subtree,
    SubtreeConsistencyProof,
    create_subtree,
    verify_subtree_consistency_proof,
)
from mtc_lab.crypto import KeyPair, SignatureProvider
from mtc_lab.merkle import MerkleTree


class CACosigner:
    """Signs only subtrees computed from its bound issuance log and CA identity."""

    def __init__(
        self,
        ca_id: str,
        log: AppendOnlyIssuanceLog,
        provider: SignatureProvider,
        key_pair: KeyPair,
        *,
        recognized_entry_extension_types: Iterable[int] = (),
        recognized_certificate_extensions: Iterable[bytes] = (),
        clock: Callable[[], float] = time,
    ) -> None:
        if not isinstance(ca_id, str):
            raise TypeError("ca_id must be a trust-anchor identifier suffix")
        if not isinstance(log, AppendOnlyIssuanceLog):
            raise TypeError("log must be an AppendOnlyIssuanceLog")
        if not isinstance(provider, SignatureProvider) or not isinstance(key_pair, KeyPair):
            raise TypeError("provider and key_pair must use the crypto provider interface")
        if key_pair.algorithm != provider.algorithm_name:
            raise ValueError("key pair algorithm does not match provider")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self.ca_id = ca_id
        self.cosigner_name = trust_anchor_name(ca_id)
        self.log = log
        self.provider = provider
        self.key_pair = key_pair
        self.recognized_entry_extension_types = frozenset(recognized_entry_extension_types)
        self.recognized_certificate_extensions = frozenset(recognized_certificate_extensions)
        self.clock = clock

    def _origin(self) -> bytes:
        return log_origin_for(self.ca_id, self.log.log_number)

    def _serialized_entries(self) -> tuple[bytes, ...]:
        records = self.log.get_entries_snapshot()
        return tuple(serialize_log_entry(record.entry) for record in records)

    def _check_entries(self, entries: tuple[bytes, ...], start: int, end: int) -> None:
        records = self.log.get_entries_snapshot()
        if len(records) != len(entries):
            raise RuntimeError("log changed while obtaining a signing view")
        if not 0 <= start <= end <= len(records):
            raise ValueError("subtree range is outside the issuance log")
        for record in records[start:end]:
            entry = record.entry
            if entry.entry_type not in (MTCLogEntryType.NULL_ENTRY, MTCLogEntryType.TBS_CERT_ENTRY):
                raise ValueError("CA cosigner does not recognize this log entry type")
            if any(
                extension.extension_type not in self.recognized_entry_extension_types
                for extension in entry.extensions
            ):
                raise ValueError("CA cosigner does not recognize a log-entry extension")
            tbs = entry.tbs_certificate_log_entry
            if tbs is not None and tbs.extensions is not None:
                if any(
                    extension not in self.recognized_certificate_extensions
                    for extension in tbs.extensions
                ):
                    raise ValueError("CA cosigner does not recognize a certificate extension")

    def sign_subtree(self, start: int, end: int) -> Cosignature:
        """Sign a zero-timestamp valid subtree computed from this CA's own log."""
        entries = self._serialized_entries()
        subtree = create_subtree(entries, self._origin(), start, end)
        self._check_entries(entries, start, end)
        statement = CosignedSubtree(
            self.cosigner_name,
            0,
            self._origin(),
            start,
            end,
            subtree.subtree_hash,
        )
        return Cosignature(
            statement,
            self.provider.algorithm_name,
            self.provider.sign(self.key_pair, statement.encode()),
        )

    def sign_checkpoint(self) -> SignedCheckpoint:
        """Sign the current complete log as a timestamped full-tree checkpoint."""
        entries = self._serialized_entries()
        size = len(entries)
        self._check_entries(entries, 0, size)
        root_hash = MerkleTree(entries).root_hash
        timestamp = int(self.clock())
        if timestamp <= 0 or timestamp > (1 << 64) - 1:
            raise ValueError("clock must return a positive Unix timestamp fitting uint64")
        origin = self._origin()
        statement = CosignedSubtree(self.cosigner_name, timestamp, origin, 0, size, root_hash)
        signature = self.provider.sign(self.key_pair, statement.encode())
        return SignedCheckpoint(
            log_origin=origin,
            tree_size=size,
            root_hash=root_hash,
            cosignatures=(Cosignature(statement, self.provider.algorithm_name, signature),),
        )


class WitnessCosigner:
    """An in-memory witness that advances only after verifying subtree consistency."""

    def __init__(
        self,
        witness_id: str,
        log_origin: bytes,
        ca_cosigner_name: bytes,
        ca_provider: SignatureProvider,
        ca_public_key: object,
        provider: SignatureProvider,
        key_pair: KeyPair,
        *,
        clock: Callable[[], float] = time,
    ) -> None:
        self.cosigner_name = trust_anchor_name(witness_id)
        if self.cosigner_name == ca_cosigner_name:
            raise ValueError("witness and CA must have distinct cosigner identities")
        if not isinstance(log_origin, bytes) or not 1 <= len(log_origin) <= 255:
            raise ValueError("log_origin must contain 1 through 255 bytes")
        if not isinstance(ca_cosigner_name, bytes) or not 1 <= len(ca_cosigner_name) <= 255:
            raise ValueError("ca_cosigner_name must contain 1 through 255 bytes")
        if not isinstance(ca_provider, SignatureProvider) or not isinstance(
            provider, SignatureProvider
        ):
            raise TypeError("cosigner providers must implement SignatureProvider")
        if not isinstance(key_pair, KeyPair) or key_pair.algorithm != provider.algorithm_name:
            raise ValueError("witness key pair does not match its provider")
        if not callable(clock):
            raise TypeError("clock must be callable")
        # Validate that the configured CA public key belongs to the configured provider.
        ca_provider.serialize_public_key(ca_public_key)
        self.log_origin = log_origin
        self.ca_cosigner_name = ca_cosigner_name
        self.ca_provider = ca_provider
        self.ca_public_key = ca_public_key
        self.provider = provider
        self.key_pair = key_pair
        self.clock = clock
        self._largest_tree: Subtree | None = None
        self._lock = RLock()

    def cosign_checkpoint(
        self,
        checkpoint: SignedCheckpoint,
        consistency_proof: SubtreeConsistencyProof | None = None,
    ) -> SignedCheckpoint:
        """Verify the CA statement and append-only continuity before witness signing."""
        if not isinstance(checkpoint, SignedCheckpoint):
            raise TypeError("checkpoint must be a SignedCheckpoint")
        if checkpoint.log_origin != self.log_origin:
            raise ValueError("checkpoint belongs to a different log origin")
        ca_signature = next(
            (
                item
                for item in checkpoint.cosignatures
                if item.cosigner_name == self.ca_cosigner_name
            ),
            None,
        )
        if (
            ca_signature is None
            or ca_signature.signature_algorithm != self.ca_provider.algorithm_name
            or not self.ca_provider.verify(
                self.ca_public_key,
                ca_signature.statement.encode(),
                ca_signature.signature,
            )
        ):
            raise ValueError("checkpoint lacks a valid configured CA cosignature")

        with self._lock:
            old_tree = self._largest_tree
            if old_tree is None:
                if consistency_proof is not None:
                    raise ValueError("initial witness checkpoint has no prior view to prove")
            else:
                if checkpoint.tree_size < old_tree.tree_size:
                    raise ValueError("witness refuses a checkpoint rollback")
                if consistency_proof is None:
                    raise ValueError("witness requires a subtree consistency proof")
                if not verify_subtree_consistency_proof(
                    old_tree,
                    consistency_proof,
                    checkpoint.root_hash,
                    checkpoint.tree_size,
                ):
                    raise ValueError("checkpoint is inconsistent with the witness's prior view")

            timestamp = int(self.clock())
            if timestamp <= 0 or timestamp > (1 << 64) - 1:
                raise ValueError("clock must return a positive Unix timestamp fitting uint64")
            statement = CosignedSubtree(
                self.cosigner_name,
                timestamp,
                self.log_origin,
                0,
                checkpoint.tree_size,
                checkpoint.root_hash,
            )
            witness_signature = Cosignature(
                statement,
                self.provider.algorithm_name,
                self.provider.sign(self.key_pair, statement.encode()),
            )
            accepted = checkpoint.add_cosignature(witness_signature)
            self._largest_tree = Subtree(
                self.log_origin,
                0,
                checkpoint.tree_size,
                checkpoint.tree_size,
                checkpoint.root_hash,
            )
            return accepted
