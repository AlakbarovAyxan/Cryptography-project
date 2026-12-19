"""Tests for the immutable issuance-log data models."""

from datetime import UTC, datetime, timedelta

import pytest

from mtc_lab.ca import (
    CertificateValidity,
    LogEntryExtension,
    MTCLogEntry,
    MTCLogEntryType,
    TBSCertificateLogEntry,
    hash_subject_public_key_info,
)

ALGORITHM_DER = b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"


def make_tbs(**overrides: object) -> TBSCertificateLogEntry:
    values: dict[str, object] = {
        "version": 2,
        "issuer": b"\x30\x00",
        "validity": CertificateValidity(
            datetime(2030, 1, 1, tzinfo=UTC),
            datetime(2031, 1, 1, tzinfo=UTC),
        ),
        "subject": b"\x30\x00",
        "subject_public_key_algorithm": ALGORITHM_DER,
        "subject_public_key_info_hash": hash_subject_public_key_info(b"opaque test SPKI DER"),
    }
    values.update(overrides)
    return TBSCertificateLogEntry(**values)  # type: ignore[arg-type]


def test_valid_certificate_log_entry_and_key_hash() -> None:
    spki = b"DER SubjectPublicKeyInfo bytes"
    tbs = make_tbs(subject_public_key_info_hash=hash_subject_public_key_info(spki))
    entry = MTCLogEntry(MTCLogEntryType.TBS_CERT_ENTRY, tbs_certificate_log_entry=tbs)
    assert entry.entry_type == 1
    assert len(tbs.subject_public_key_info_hash) == 32
    assert tbs.subject_public_key_info_hash == hash_subject_public_key_info(spki)


def test_hash_subject_public_key_info_is_ordinary_sha256() -> None:
    import hashlib

    spki = b"spki bytes"
    assert hash_subject_public_key_info(spki) == hashlib.sha256(spki).digest()


def test_invalid_validity_ranges_are_rejected() -> None:
    now = datetime.now(UTC)
    with pytest.raises(ValueError, match="earlier"):
        CertificateValidity(now, now)
    with pytest.raises(ValueError, match="earlier"):
        CertificateValidity(now + timedelta(days=1), now)


@pytest.mark.parametrize("field", ["not_before", "not_after"])
def test_naive_datetime_is_rejected(field: str) -> None:
    now = datetime(2030, 1, 1, tzinfo=UTC)
    values = {"not_before": now, "not_after": now + timedelta(days=1)}
    values[field] = datetime(2030, 1, 1)
    with pytest.raises(ValueError, match="timezone-aware"):
        CertificateValidity(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [b"short", b"x" * 33, "not bytes"])
def test_invalid_public_key_hash_is_rejected(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        make_tbs(subject_public_key_info_hash=value)


@pytest.mark.parametrize("algorithm", [b"", b"\x30\x00", b"\x30\x01\x06", "DER"])
def test_invalid_algorithm_identifier_is_rejected(algorithm: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        make_tbs(subject_public_key_algorithm=algorithm)


def test_log_entry_extension_validates_type_and_data() -> None:
    assert LogEntryExtension(65535, b"x").extension_type == 65535
    assert len(LogEntryExtension(0, b"x" * 65535).extension_data) == 65535
    for invalid_type in (-1, 65536, True, "1"):
        with pytest.raises(ValueError):
            LogEntryExtension(invalid_type, b"")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        LogEntryExtension(1, "not bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="65,535"):
        LogEntryExtension(1, b"x" * 65536)


def test_extensions_are_sorted_and_unique() -> None:
    entry = MTCLogEntry(
        0,
        extensions=(LogEntryExtension(9, b"z"), LogEntryExtension(2, b"b")),
    )
    assert [extension.extension_type for extension in entry.extensions] == [2, 9]
    with pytest.raises(ValueError, match="duplicate"):
        MTCLogEntry(0, extensions=(LogEntryExtension(2, b"a"), LogEntryExtension(2, b"b")))


def test_entry_types_and_structural_combinations() -> None:
    assert MTCLogEntry(MTCLogEntryType.NULL_ENTRY).tbs_certificate_log_entry is None
    tbs_entry = MTCLogEntry(1, tbs_certificate_log_entry=make_tbs())
    assert tbs_entry.entry_type == 1
    with pytest.raises(ValueError):
        MTCLogEntry(0, tbs_certificate_log_entry=make_tbs())
    with pytest.raises(ValueError):
        MTCLogEntry(1)
    with pytest.raises(ValueError):
        MTCLogEntry(2)


def test_oversized_serialized_log_entry_is_rejected_at_model_boundary() -> None:
    with pytest.raises(ValueError, match="65,535"):
        MTCLogEntry(0, extensions=(LogEntryExtension(1, b"x" * 32760),))
