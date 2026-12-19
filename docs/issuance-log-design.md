# MTC issuance log design

This prototype uses the [MTC Internet-Draft, draft-ietf-plants-merkle-tree-certs-09, Sections 5.2, 5.2.1, and 6.2](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09#section-5.2) as its design reference. The draft is work in progress. This milestone implements an educational data model and in-memory log; it is not complete MTC protocol or wire-format compliance.

## Purpose and entry model

An MTC issuance log is a CA-maintained append-only sequence of statements the CA has validated and certified. A certificate is a larger object presented to a relying party. A log entry is the information committed by the CA; in the `tbs_cert_entry` case it includes certificate fields such as issuer, validity, subject, the public-key algorithm, and a hash of the SubjectPublicKeyInfo. It omits the private key, full public key, and certificate signature. A `null_entry` contains no certificate statement.

The public key is represented by ordinary SHA-256 over DER-encoded SubjectPublicKeyInfo bytes. This keeps full public key material out of each log entry while binding a later-presented public key to the logged statement. The algorithm identifier is retained as opaque DER bytes alongside the hash.

## Serialization and Merkle commitment

The draft defines a TLS-style binary `MTCLogEntry` structure whose TBS entry contents are DER fields. This project instead serializes the strongly typed models to deterministic canonical JSON encoded as UTF-8. Keys are sorted, separators are fixed, binary data is lowercase hexadecimal, and datetimes are normalized to UTC ISO 8601. The JSON is an internal prototype representation, **not** the official MTC TLS/DER encoding. Serialization is isolated in `ca/serialization.py` so a standards-compatible codec can replace it without changing log operations.

The issuance log appends the serialized entry bytes as the data value for one leaf of the existing RFC 9162 Merkle Tree implementation. Its SHA-256 leaf and internal-node hashing are provided by `mtc_lab.merkle`; the log does not duplicate that logic. The draft caps each serialized MTC log entry at 65,535 bytes, which this codec enforces.

## Indexes, serial numbers, proofs, and snapshots

Each log has a number from 1 through 65,535. Entries receive consecutive zero-based indexes, with up to `2^48 - 1` entries. The certificate serial number is `(log_number << 48) | index`. Duplicate entry values are allowed and receive distinct indexes and serial numbers.

`get_inclusion_proof(index)` asks the existing Merkle Tree for the shortest path for that entry's serialized bytes. A verifier checks the entry bytes, proof, and a root hash. `get_snapshot()` captures the log number, current tree size, and Merkle root. It is an **unsigned snapshot**, not a trusted checkpoint: a root alone does not establish who produced it, whether it is an honest log view, or whether the CA stands behind its contents. Authentication and cosigning are future work.

```mermaid
flowchart LR
    A[TBSCertificateLogEntry model] --> B[Canonical JSON codec]
    C[MTCLogEntry extensions and type] --> B
    B --> D[AppendOnlyIssuanceLog]
    D --> E[Existing RFC 9162 MerkleTree]
    E --> F[Unsigned LogSnapshot]
    E --> G[InclusionProof]
```

The implementation is in-memory only. It does not rotate logs, persist entries, construct X.509 certificates, sign snapshots, authenticate roots, or implement cosigners, subtree proofs, landmark-relative certificates, or verification.
