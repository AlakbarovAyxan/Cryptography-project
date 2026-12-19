"""Deterministic prototype JSON serialization for MTC log entries.

This is an internal representation, not the TLS/DER wire format in the MTC draft.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from mtc_lab.ca.models import (
    MAX_LOG_ENTRY_SIZE,
    CertificateValidity,
    LogEntryExtension,
    MTCLogEntry,
    MTCLogEntryType,
    TBSCertificateLogEntry,
)


def _utc_isoformat(value: object) -> str:

    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("serialized validity values must be timezone-aware datetimes")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _entry_object(entry: MTCLogEntry) -> dict[str, object]:
    if not isinstance(entry, MTCLogEntry):
        raise TypeError("entry must be an MTCLogEntry")
    if entry.entry_type == MTCLogEntryType.NULL_ENTRY:
        tbs_object: dict[str, object] | None = None
    elif entry.entry_type == MTCLogEntryType.TBS_CERT_ENTRY:
        tbs = entry.tbs_certificate_log_entry
        if tbs is None:
            raise ValueError("tbs_cert_entry requires a TBSCertificateLogEntry")
        tbs_object = {
            "version": tbs.version,
            "issuer_der_hex": tbs.issuer.hex(),
            "validity": {
                "not_after": _utc_isoformat(tbs.validity.not_after),
                "not_before": _utc_isoformat(tbs.validity.not_before),
            },
            "subject_der_hex": tbs.subject.hex(),
            "subject_public_key_algorithm_der_hex": tbs.subject_public_key_algorithm.hex(),
            "subject_public_key_info_hash_hex": tbs.subject_public_key_info_hash.hex(),
            "issuer_unique_id_hex": (
                tbs.issuer_unique_id.hex() if tbs.issuer_unique_id is not None else None
            ),
            "subject_unique_id_hex": (
                tbs.subject_unique_id.hex() if tbs.subject_unique_id is not None else None
            ),
            "extensions_der_hex": (
                [extension.hex() for extension in tbs.extensions]
                if tbs.extensions is not None
                else None
            ),
        }
    else:
        raise ValueError("unsupported MTC log entry type")

    return {
        "entry_type": int(entry.entry_type),
        "extensions": [
            {
                "extension_data_hex": extension.extension_data.hex(),
                "extension_type": extension.extension_type,
            }
            for extension in entry.extensions
        ],
        "tbs_certificate_log_entry": tbs_object,
    }


def serialize_log_entry(entry: MTCLogEntry) -> bytes:
    """Serialize an entry as canonical UTF-8 JSON, enforcing the draft size cap.

    The JSON form is for this prototype only; it is not the MTC TLS/DER wire format.
    """
    payload = json.dumps(
        _entry_object(entry),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(payload) > MAX_LOG_ENTRY_SIZE:
        raise ValueError("serialized MTC log entry exceeds 65,535 bytes")
    return payload


def deserialize_log_entry(data: bytes) -> MTCLogEntry:
    """Decode only canonical prototype JSON and validate it with the entry models."""
    if not isinstance(data, bytes) or not data or len(data) > MAX_LOG_ENTRY_SIZE:
        raise ValueError("entry data must be non-empty bytes within the draft size limit")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("entry data must be valid UTF-8 JSON") from exc
    if not isinstance(value, dict) or set(value) != {
        "entry_type",
        "extensions",
        "tbs_certificate_log_entry",
    }:
        raise ValueError("entry data has missing or unknown fields")
    if not isinstance(value["extensions"], list):
        raise ValueError("entry extensions must be a list")
    try:
        extensions = tuple(
            LogEntryExtension(item["extension_type"], bytes.fromhex(item["extension_data_hex"]))
            for item in value["extensions"]
            if isinstance(item, dict) and set(item) == {"extension_data_hex", "extension_type"}
        )
        if len(extensions) != len(value["extensions"]):
            raise ValueError("malformed extension")
        entry_type = value["entry_type"]
        tbs_value = value["tbs_certificate_log_entry"]
        if entry_type == int(MTCLogEntryType.NULL_ENTRY):
            if tbs_value is not None:
                raise ValueError("null_entry must not contain certificate data")
            entry = MTCLogEntry(entry_type, extensions)
        elif entry_type == int(MTCLogEntryType.TBS_CERT_ENTRY):
            required = {
                "extensions_der_hex",
                "issuer_der_hex",
                "subject_der_hex",
                "validity",
                "subject_public_key_algorithm_der_hex",
                "subject_public_key_info_hash_hex",
                "subject_unique_id_hex",
                "issuer_unique_id_hex",
                "version",
            }
            if not isinstance(tbs_value, dict) or set(tbs_value) != required:
                raise ValueError("malformed TBSCertificateLogEntry")
            validity = tbs_value["validity"]
            if not isinstance(validity, dict) or set(validity) != {"not_after", "not_before"}:
                raise ValueError("malformed validity interval")

            def unhex(item: object) -> bytes | None:
                if item is None:
                    return None
                if not isinstance(item, str):
                    raise ValueError("hex field must be text")
                return bytes.fromhex(item)

            extensions_der = tbs_value["extensions_der_hex"]
            if extensions_der is not None and not isinstance(extensions_der, list):
                raise ValueError("certificate extensions must be a list or null")
            from datetime import datetime

            tbs = TBSCertificateLogEntry(
                tbs_value["version"],
                unhex(tbs_value["issuer_der_hex"]),  # type: ignore[arg-type]
                CertificateValidity(
                    datetime.fromisoformat(validity["not_before"].replace("Z", "+00:00")),
                    datetime.fromisoformat(validity["not_after"].replace("Z", "+00:00")),
                ),
                unhex(tbs_value["subject_der_hex"]),  # type: ignore[arg-type]
                unhex(tbs_value["subject_public_key_algorithm_der_hex"]),  # type: ignore[arg-type]
                unhex(tbs_value["subject_public_key_info_hash_hex"]),  # type: ignore[arg-type]
                unhex(tbs_value["issuer_unique_id_hex"]),
                unhex(tbs_value["subject_unique_id_hex"]),
                tuple(unhex(item) for item in extensions_der)
                if extensions_der is not None
                else None,
            )
            entry = MTCLogEntry(entry_type, extensions, tbs)
        else:
            raise ValueError("unsupported entry type")
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError("entry data contains invalid MTC log entry fields") from exc
    if serialize_log_entry(entry) != data:
        raise ValueError("entry data is not in canonical prototype JSON form")
    return entry
