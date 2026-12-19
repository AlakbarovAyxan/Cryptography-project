"""Validated immutable data models for the MTC issuance log prototype."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from hashlib import sha256 as _sha256

MAX_EXTENSION_TYPE = (1 << 16) - 1
MAX_EXTENSION_DATA_SIZE = (1 << 16) - 1
MAX_LOG_ENTRY_SIZE = (1 << 16) - 1
SHA256_SIZE = 32


def _require_bytes(value: object, field_name: str, *, non_empty: bool = False) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")
    if non_empty and not value:
        raise ValueError(f"{field_name} must not be empty")


def _read_der_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    length_octets = first & 0x7F
    if length_octets == 0 or length_octets > 4 or offset + length_octets > len(data):
        raise ValueError("invalid DER length")
    if data[offset] == 0:
        raise ValueError("non-canonical DER length")
    length = int.from_bytes(data[offset : offset + length_octets], "big")
    if length < 0x80:
        raise ValueError("non-canonical DER length")
    return length, offset + length_octets


def _read_der_value(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("truncated DER value")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("high-tag-number DER values are unsupported here")
    length, content_offset = _read_der_length(data, offset + 1)
    end = content_offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return tag, data[content_offset:end], end


def _validate_algorithm_identifier(der: bytes) -> None:
    """Validate the outer DER AlgorithmIdentifier and its required OID."""
    tag, sequence_content, end = _read_der_value(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("subject public key algorithm must be one DER SEQUENCE")
    oid_tag, oid_content, offset = _read_der_value(sequence_content, 0)
    if oid_tag != 0x06 or not oid_content:
        raise ValueError("algorithm identifier must begin with a non-empty OBJECT IDENTIFIER")
    # DER OID arcs use base-128 groups; each subidentifier must terminate and
    # must not start with a redundant zero continuation group.
    if oid_content[0] == 0x80:
        raise ValueError("algorithm OBJECT IDENTIFIER is not canonical DER")
    if oid_content[-1] & 0x80:
        raise ValueError("truncated algorithm OBJECT IDENTIFIER")
    if any(oid_content[index] == 0x80 for index in range(1, len(oid_content))):
        raise ValueError("algorithm OBJECT IDENTIFIER is not canonical DER")
    if offset < len(sequence_content):
        _, _, offset = _read_der_value(sequence_content, offset)
    if offset != len(sequence_content):
        raise ValueError("algorithm identifier has unexpected DER fields")


def hash_subject_public_key_info(spki_der: bytes) -> bytes:
    """Return ordinary SHA-256 over DER-encoded SubjectPublicKeyInfo bytes."""
    _require_bytes(spki_der, "spki_der", non_empty=True)
    return _sha256(spki_der).digest()


@dataclass(frozen=True)
class CertificateValidity:
    """A certificate validity interval with timezone-aware endpoints."""

    not_before: datetime
    not_after: datetime

    def __post_init__(self) -> None:
        for name, value in (("not_before", self.not_before), ("not_after", self.not_after)):
            if not isinstance(value, datetime):
                raise TypeError(f"{name} must be a datetime")
            if value.utcoffset() is None:
                raise ValueError(f"{name} must be timezone-aware")
        if self.not_before >= self.not_after:
            raise ValueError("not_before must be earlier than not_after")


@dataclass(frozen=True)
class LogEntryExtension:
    """One typed opaque extension attached to an MTC log entry."""

    extension_type: int
    extension_data: bytes

    def __post_init__(self) -> None:
        if (
            not isinstance(self.extension_type, int)
            or isinstance(self.extension_type, bool)
            or not 0 <= self.extension_type <= MAX_EXTENSION_TYPE
        ):
            raise ValueError("extension_type must be an integer in the uint16 range")
        _require_bytes(self.extension_data, "extension_data")
        if len(self.extension_data) > MAX_EXTENSION_DATA_SIZE:
            raise ValueError("extension_data exceeds 65,535 bytes")


@dataclass(frozen=True)
class TBSCertificateLogEntry:
    """Certificate fields committed by a tbs_cert_entry, without key or signature."""

    version: int
    issuer: bytes
    validity: CertificateValidity
    subject: bytes
    subject_public_key_algorithm: bytes
    subject_public_key_info_hash: bytes
    issuer_unique_id: bytes | None = None
    subject_unique_id: bytes | None = None
    extensions: tuple[bytes, ...] | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.version, int)
            or isinstance(self.version, bool)
            or self.version not in (0, 1, 2)
        ):
            raise ValueError("version must be an X.509 version value (0, 1, or 2)")
        _require_bytes(self.issuer, "issuer", non_empty=True)
        _require_bytes(self.subject, "subject", non_empty=True)
        if not isinstance(self.validity, CertificateValidity):
            raise TypeError("validity must be a CertificateValidity")
        _require_bytes(
            self.subject_public_key_algorithm,
            "subject_public_key_algorithm",
            non_empty=True,
        )
        _validate_algorithm_identifier(self.subject_public_key_algorithm)
        _require_bytes(self.subject_public_key_info_hash, "subject_public_key_info_hash")
        if len(self.subject_public_key_info_hash) != SHA256_SIZE:
            raise ValueError("subject_public_key_info_hash must be a 32-byte SHA-256 digest")
        for name, value in (
            ("issuer_unique_id", self.issuer_unique_id),
            ("subject_unique_id", self.subject_unique_id),
        ):
            if value is not None:
                _require_bytes(value, name)
        if self.extensions is not None:
            extensions = tuple(self.extensions)
            for extension in extensions:
                _require_bytes(extension, "certificate extension")
            object.__setattr__(self, "extensions", extensions)


class MTCLogEntryType(IntEnum):
    """Entry type values defined by the referenced MTC draft."""

    NULL_ENTRY = 0
    TBS_CERT_ENTRY = 1


@dataclass(frozen=True)
class MTCLogEntry:
    """An outer MTC log entry with sorted, unique entry extensions."""

    entry_type: int
    extensions: tuple[LogEntryExtension, ...] = ()
    tbs_certificate_log_entry: TBSCertificateLogEntry | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.entry_type, int)
            or isinstance(self.entry_type, bool)
            or self.entry_type not in (MTCLogEntryType.NULL_ENTRY, MTCLogEntryType.TBS_CERT_ENTRY)
        ):
            raise ValueError("entry_type must be null_entry (0) or tbs_cert_entry (1)")
        extensions = tuple(self.extensions)
        if any(not isinstance(extension, LogEntryExtension) for extension in extensions):
            raise TypeError("extensions must contain LogEntryExtension values")
        extension_types = [extension.extension_type for extension in extensions]
        if len(extension_types) != len(set(extension_types)):
            raise ValueError("duplicate log-entry extension types are not allowed")
        extensions = tuple(sorted(extensions, key=lambda extension: extension.extension_type))
        object.__setattr__(self, "extensions", extensions)

        if self.entry_type == MTCLogEntryType.NULL_ENTRY:
            if self.tbs_certificate_log_entry is not None:
                raise ValueError("null_entry cannot contain a TBSCertificateLogEntry")
        elif not isinstance(self.tbs_certificate_log_entry, TBSCertificateLogEntry):
            raise ValueError("tbs_cert_entry requires a TBSCertificateLogEntry")

        # Keep the draft size limit tied to the actual selected prototype codec.
        from mtc_lab.ca.serialization import serialize_log_entry

        serialize_log_entry(self)
