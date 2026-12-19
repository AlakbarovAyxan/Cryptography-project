"""Tests for the append-only in-memory MTC issuance log."""

from datetime import UTC, datetime, timedelta

import pytest

from mtc_lab.ca import (
    AppendOnlyIssuanceLog,
    CertificateValidity,
    LogEntryExtension,
    MTCLogEntry,
    TBSCertificateLogEntry,
    hash_subject_public_key_info,
    serialize_log_entry,
)
from mtc_lab.merkle import MerkleTree, verify_inclusion_proof

ALGORITHM_DER = b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"


def make_entry(label: bytes = b"one") -> MTCLogEntry:
    start = datetime(2030, 1, 1, tzinfo=UTC)
    tbs = TBSCertificateLogEntry(
        version=2,
        issuer=b"\x30\x00",
        validity=CertificateValidity(start, start + timedelta(days=365)),
        subject=b"\x30\x00",
        subject_public_key_algorithm=ALGORITHM_DER,
        subject_public_key_info_hash=hash_subject_public_key_info(b"spki-" + label),
    )
    return MTCLogEntry(1, (LogEntryExtension(4, label),), tbs)


def test_empty_log_has_correct_empty_merkle_root_and_snapshot() -> None:
    log = AppendOnlyIssuanceLog()
    empty_tree = MerkleTree()
    assert log.log_number == 1
    assert log.get_tree_size() == 0
    assert log.get_root_hash() == empty_tree.root_hash
    assert log.get_snapshot().tree_size == 0
    assert log.get_snapshot().root_hash == empty_tree.root_hash


def test_first_and_subsequent_records_receive_consecutive_indexes_and_serials() -> None:
    log = AppendOnlyIssuanceLog()
    first = log.append(make_entry(b"first"))
    second = log.append(make_entry(b"second"))
    assert (first.index, second.index) == (0, 1)
    assert (first.serial_number, second.serial_number) == (1 << 48, (1 << 48) | 1)
    assert first.log_number == second.log_number == 1
    assert log.get_tree_size() == 2


def test_root_uses_serialized_entry_bytes_as_merkle_leaves() -> None:
    entries = [make_entry(b"alpha"), make_entry(b"beta"), make_entry(b"gamma")]
    log = AppendOnlyIssuanceLog()
    for entry in entries:
        log.append(entry)
    reference_tree = MerkleTree([serialize_log_entry(entry) for entry in entries])
    assert log.get_root_hash() == reference_tree.root_hash
    assert log.get_tree_size() == 3


def test_inclusion_proof_verifies_for_serialized_log_entry() -> None:
    log = AppendOnlyIssuanceLog()
    records = [log.append(make_entry(label)) for label in (b"a", b"b", b"c", b"d", b"e")]
    target = records[3]
    proof = log.get_inclusion_proof(target.index)
    assert verify_inclusion_proof(serialize_log_entry(target.entry), proof, log.get_root_hash())


def test_duplicate_entries_are_distinct_log_records() -> None:
    log = AppendOnlyIssuanceLog()
    first = log.append(make_entry(b"duplicate"))
    second = log.append(make_entry(b"duplicate"))
    assert first.entry == second.entry
    assert first.index == 0 and second.index == 1
    assert first.serial_number != second.serial_number
    assert log.get_tree_size() == 2


def test_returned_records_are_immutable_and_do_not_mutate_log() -> None:
    log = AppendOnlyIssuanceLog()
    record = log.append(make_entry(b"immutable"))
    original_root = log.get_root_hash()
    with pytest.raises((AttributeError, TypeError)):
        record.index = 9  # type: ignore[misc]
    with pytest.raises((AttributeError, TypeError)):
        record.entry.extensions[0].extension_data = b"changed"  # type: ignore[misc]
    assert log.get_entry(0) == record
    assert log.get_root_hash() == original_root


def test_invalid_append_does_not_change_log_state() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry(b"good"))
    before = log.get_snapshot()
    with pytest.raises(TypeError, match="MTCLogEntry"):
        log.append(object())  # type: ignore[arg-type]
    assert log.get_snapshot() == before


def test_invalid_indexes_are_rejected() -> None:
    log = AppendOnlyIssuanceLog()
    log.append(make_entry())
    for index in (-1, 1):
        with pytest.raises(IndexError):
            log.get_entry(index)
        with pytest.raises(IndexError):
            log.get_inclusion_proof(index)
    with pytest.raises(TypeError):
        log.get_entry(True)
    with pytest.raises(TypeError):
        log.get_inclusion_proof(False)


def test_snapshot_contains_current_unsigned_tree_state() -> None:
    log = AppendOnlyIssuanceLog()
    initial = log.get_snapshot()
    log.append(make_entry(b"new"))
    current = log.get_snapshot()
    assert initial.tree_size == 0
    assert initial.root_hash != current.root_hash
    assert current.tree_size == 1
    assert current.root_hash == log.get_root_hash()


def test_multiple_log_numbers_produce_correct_serial_numbers() -> None:
    log = AppendOnlyIssuanceLog(log_number=7)
    record = log.append(make_entry(b"log seven"))
    assert record.log_number == 7
    assert record.serial_number == (7 << 48)
    with pytest.raises(ValueError):
        AppendOnlyIssuanceLog(0)
    with pytest.raises(ValueError):
        AppendOnlyIssuanceLog(65536)
    with pytest.raises(ValueError):
        AppendOnlyIssuanceLog(True)  # type: ignore[arg-type]


def test_log_record_serial_number_is_validated() -> None:
    from mtc_lab.ca import LogRecord

    with pytest.raises(ValueError):
        LogRecord(1, 0, 0, make_entry())
