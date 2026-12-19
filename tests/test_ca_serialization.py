"""Tests for the deterministic prototype JSON log-entry codec."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from mtc_lab.ca import (
    CertificateValidity,
    LogEntryExtension,
    MTCLogEntry,
    TBSCertificateLogEntry,
    hash_subject_public_key_info,
    serialize_log_entry,
)

ALGORITHM_DER = b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"


def make_entry(
    *,
    issuer: bytes = b"\x30\x00",
    extension_data: bytes = b"\x00\xff",
    not_before: datetime | None = None,
) -> MTCLogEntry:
    start = not_before or datetime(2030, 1, 1, tzinfo=UTC)
    validity = CertificateValidity(start, start + timedelta(days=365))
    tbs = TBSCertificateLogEntry(
        version=2,
        issuer=issuer,
        validity=validity,
        subject=b"\x30\x00",
        subject_public_key_algorithm=ALGORITHM_DER,
        subject_public_key_info_hash=hash_subject_public_key_info(b"test SPKI DER"),
        issuer_unique_id=b"\x01\x02",
        extensions=(b"\x30\x00",),
    )
    return MTCLogEntry(1, (LogEntryExtension(7, extension_data),), tbs)


def test_serialization_is_deterministic_for_identical_models() -> None:
    entry = make_entry()
    assert serialize_log_entry(entry) == serialize_log_entry(entry)
    assert serialize_log_entry(make_entry()) == serialize_log_entry(entry)


def test_binary_fields_use_lowercase_hex() -> None:
    payload = serialize_log_entry(make_entry())
    assert b'"extension_data_hex":"00ff"' in payload
    assert b'"issuer_der_hex":"3000"' in payload
    assert b'"issuer_unique_id_hex":"0102"' in payload
    assert b'"subject_public_key_info_hash_hex":"' in payload


def test_datetimes_are_normalized_to_utc_iso8601() -> None:
    utc_start = datetime(2030, 1, 1, tzinfo=UTC)
    offset_start = datetime(2030, 1, 1, 5, tzinfo=timezone(timedelta(hours=5)))
    assert serialize_log_entry(make_entry(not_before=utc_start)) == serialize_log_entry(
        make_entry(not_before=offset_start)
    )
    assert b"2030-01-01T00:00:00.000000Z" in serialize_log_entry(make_entry())


def test_null_entry_has_deterministic_representation() -> None:
    assert serialize_log_entry(MTCLogEntry(0)) == (
        b'{"entry_type":0,"extensions":[],"tbs_certificate_log_entry":null}'
    )


def test_different_entry_contents_change_serialized_bytes() -> None:
    assert serialize_log_entry(make_entry(issuer=b"\x30\x00")) != serialize_log_entry(
        make_entry(issuer=b"\x30\x01\x05")
    )
    assert serialize_log_entry(make_entry(extension_data=b"a")) != serialize_log_entry(
        make_entry(extension_data=b"b")
    )


def test_invalid_serialization_input_is_rejected() -> None:
    with pytest.raises(TypeError, match="MTCLogEntry"):
        serialize_log_entry({"entry_type": 0})  # type: ignore[arg-type]


def test_serializer_enforces_maximum_entry_size() -> None:
    with pytest.raises(ValueError, match="65,535"):
        serialize_log_entry(MTCLogEntry(0, (LogEntryExtension(1, b"x" * 32760),)))
