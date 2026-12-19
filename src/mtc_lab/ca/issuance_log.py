"""In-memory append-only MTC issuance log backed by the package Merkle Tree."""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

from mtc_lab.ca.models import MAX_LOG_ENTRY_SIZE, MTCLogEntry
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.merkle import InclusionProof, MerkleTree

MAX_LOG_NUMBER = (1 << 16) - 1
MAX_LOG_ENTRIES = (1 << 48) - 1
MAX_INDEX = MAX_LOG_ENTRIES - 1
MAX_SERIAL_NUMBER = (1 << 64) - 1


def _validate_log_number(log_number: int) -> None:
    if (
        not isinstance(log_number, int)
        or isinstance(log_number, bool)
        or not 1 <= log_number <= MAX_LOG_NUMBER
    ):
        raise ValueError("log_number must be an integer from 1 through 65,535")


def _serial_number(log_number: int, index: int) -> int:
    """Construct the draft's 16-bit-log-number / 48-bit-index serial."""
    _validate_log_number(log_number)
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index <= MAX_INDEX:
        raise ValueError("index must be within the supported 48-bit log range")
    serial = (log_number << 48) | index
    if serial > MAX_SERIAL_NUMBER:
        raise ValueError("serial number exceeds the unsigned 64-bit range")
    return serial


@dataclass(frozen=True)
class LogRecord:
    """An immutable entry and its assigned log position and certificate serial."""

    log_number: int
    index: int
    serial_number: int
    entry: MTCLogEntry

    def __post_init__(self) -> None:
        expected = _serial_number(self.log_number, self.index)
        if self.serial_number != expected:
            raise ValueError("serial_number does not match log_number and index")
        if not isinstance(self.entry, MTCLogEntry):
            raise TypeError("entry must be an MTCLogEntry")


@dataclass(frozen=True)
class LogSnapshot:
    """An unsigned point-in-time description of one log's current Merkle tree."""

    log_number: int
    tree_size: int
    root_hash: bytes

    def __post_init__(self) -> None:
        _validate_log_number(self.log_number)
        if (
            not isinstance(self.tree_size, int)
            or isinstance(self.tree_size, bool)
            or not 0 <= self.tree_size <= MAX_LOG_ENTRIES
        ):
            raise ValueError("tree_size is outside the supported log range")
        if not isinstance(self.root_hash, bytes) or len(self.root_hash) != 32:
            raise ValueError("root_hash must be a 32-byte SHA-256 digest")


class AppendOnlyIssuanceLog:
    """An in-memory, append-only sequence of serialized MTC log entries."""

    def __init__(self, log_number: int = 1) -> None:
        """Create an empty log with a valid MTC log number."""
        _validate_log_number(log_number)
        self._log_number = log_number
        self._records: tuple[LogRecord, ...] = ()
        self._serialized_entries: tuple[bytes, ...] = ()
        self._tree = MerkleTree()
        self._lock = RLock()

    @property
    def log_number(self) -> int:
        """Return this log's configured number."""
        return self._log_number

    def append(self, entry: MTCLogEntry) -> LogRecord:
        """Validate and append an entry, assigning its next index and serial."""
        if not isinstance(entry, MTCLogEntry):
            raise TypeError("entry must be an MTCLogEntry")
        serialized = serialize_log_entry(entry)
        if len(serialized) > MAX_LOG_ENTRY_SIZE:
            raise ValueError("serialized MTC log entry exceeds 65,535 bytes")

        with self._lock:
            index = len(self._records)
            if index >= MAX_LOG_ENTRIES:
                raise OverflowError("the issuance log has reached its maximum entry count")
            record = LogRecord(
                log_number=self._log_number,
                index=index,
                serial_number=_serial_number(self._log_number, index),
                entry=entry,
            )
            # Allocate record state before mutating the tree. MerkleTree.append
            # accepts only bytes and appends exactly once; reference assignments
            # after it succeed without exposing an intermediate state to readers.
            new_records = (*self._records, record)
            new_serialized_entries = (*self._serialized_entries, serialized)
            self._tree.append(serialized)
            self._records = new_records
            self._serialized_entries = new_serialized_entries
            return record

    def get_entry(self, index: int) -> LogRecord:
        """Return a record by zero-based index or raise IndexError."""
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("entry index must be an integer")
        with self._lock:
            if index < 0 or index >= len(self._records):
                raise IndexError("entry index is outside the log")
            return self._records[index]

    def get_entries_snapshot(self) -> tuple[LogRecord, ...]:
        """Return an immutable point-in-time sequence of all log records."""
        with self._lock:
            return self._records

    def get_inclusion_proof(self, index: int) -> InclusionProof:
        """Return an inclusion proof for the serialized entry at *index*."""
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("entry index must be an integer")
        with self._lock:
            if index < 0 or index >= len(self._records):
                raise IndexError("entry index is outside the log")
            return self._tree.inclusion_proof(index)

    def get_root_hash(self) -> bytes:
        """Return the current RFC 9162 Merkle Tree Hash of serialized entries."""
        with self._lock:
            return self._tree.root_hash

    def get_tree_size(self) -> int:
        """Return the number of entries currently committed to this log."""
        with self._lock:
            return len(self._records)

    def get_snapshot(self) -> LogSnapshot:
        """Return an unsigned snapshot of the current log state."""
        with self._lock:
            return LogSnapshot(
                log_number=self._log_number,
                tree_size=len(self._records),
                root_hash=self._tree.root_hash,
            )
