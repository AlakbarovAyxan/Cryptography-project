# MTC checkpoints, subtrees, and cosigners

## Scope and draft reference

This educational milestone implements the selected algorithms and signature statement from [draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09). The draft's actual section layout is: 4.1 subtree definition, 4.2 examples, 4.3 subtree inclusion proofs, 4.4 subtree consistency proofs, 5.3 cosigners and signature semantics, 5.3.1 CosignedSubtree encoding, 5.3.2 signature semantics, 5.3.3 algorithm configuration, 5.4 CA cosigners, and 7.3 trusted cosigner policy. This follows the `-09` text rather than the section numbers paraphrased in the request.

This is not complete MTC protocol compliance. It does not construct standalone certificate bundles, landmark-relative certificates, or every related TLS proof structure. The existing CA JSON entry codec remains prototype-only; its serialized bytes are the leaf values used by this lab.

## Subtrees and proofs

A subtree is the Merkle Tree Hash of a half-open entry interval `[start, end)`. The interval is valid when `0 <= start <= end <= tree_size` and `start` is a multiple of `BIT_CEIL(end - start)`. Empty ranges are valid and hash to `SHA256(b"")`. A non-power-of-two tree can contain aligned subtrees such as `[8, 13)` in a tree of size 14, while an unaligned interval such as `[1, 5)` is rejected.

Subtree hashes and inclusion paths use the existing `MerkleTree`, `hash_node`, and RFC 9162 inclusion verifier. The draft's Section 4.3 proof operates over the subtree's local entry sequence; APIs retain the absolute index and range in `SubtreeInclusionProof` and convert to a relative index for verification.

Subtree consistency follows draft Sections 4.4.1 and 4.4.3. Generation recursively follows the tree's canonical power-of-two split and includes the required sibling commitments. Verification reconstructs both the stated subtree root and the larger tree root, then checks the exact range, sizes, proof consumption, and hashes. The subtree node hashing calls the existing package hash helper rather than implementing a second hash construction. A `[0, old_size)` subtree consistency proof is also used to verify that a later checkpoint extends a witness's prior view.

## CosignedSubtree encoding and signatures

`CosignedSubtree.encode()` produces the draft-09 TLS presentation encoding exactly:

```text
"subtree/v1\n\0" || opaque8(cosigner_name) || uint64(timestamp)
                  || opaque8(log_origin) || uint64(start) || uint64(end)
                  || subtree_hash
```

The 12-byte label provides signature domain separation. `cosigner_name` and `log_origin` are ASCII `oid/1.3.6.1.4.1.` plus the dotted-decimal trust-anchor identifier arcs. An issuance log origin appends `.0.{log_number}` to the CA identifier. The integer fields are unsigned 64-bit big-endian values, and the SHA-256 hash is 32 bytes. This signed statement is not the JSON serialization used for log leaves.

A zero timestamp permits a valid subtree range and makes no signing-time or largest-tree statement. A nonzero timestamp is the Unix time at signing; the statement must cover `[0, end)`, where `end` is the cosigner's largest consistent tree size. ECDSA P-256/SHA-256 and standardized ML-DSA-44 are supported through the existing provider interface. The full encoded structure, including label, cosigner identity, log origin, range, timestamp, and hash, is signed.

## CA cosigner

`CACosigner` is bound to one `AppendOnlyIssuanceLog` and a configured CA trust-anchor ID. It computes a selected subtree from an immutable record snapshot of that log, checks entry types and configured recognized extension sets, and signs that computed statement. A timestamped checkpoint is always the complete tree `[0, tree_size)` and uses the root computed from the same captured entries. The default recognized extension sets are empty, so unknown log-entry or certificate extensions fail closed until the caller explicitly configures their semantics.

The CA role represents a CA assertion that it certified every entry in the signed subtree. It is not a general-purpose signature service. The cosigner's private key remains behind the existing provider's opaque key-pair handle.

## Witness and authenticated checkpoints

`WitnessCosigner` verifies a configured CA signature and log origin. On first contact it bootstraps from that signed checkpoint; thereafter it requires a subtree consistency proof from its last accepted complete-tree subtree before it signs a newer view. It rejects rollback, conflicting equal-size roots, malformed proofs, and changed log origins. Its in-memory state is educational and does not provide production transparency or durable-log guarantees.

`LogSnapshot` remains unsigned. `SignedCheckpoint` contains the complete-tree root and timestamped cosignatures. `CosignerTrustPolicy.authenticate()` validates configured public keys, the required CA cosigner, the expected log origin, every supplied cosigner identity and signature, and the configured witness quorum. It returns a distinct `AuthenticatedCheckpoint` marker only after those checks. When given a previously authenticated checkpoint, the policy also requires a valid consistency proof. A Merkle proof or unsigned snapshot alone does not establish certificate authenticity or transparency.

This prototype deliberately rejects unknown cosigners to satisfy the project's fail-closed policy. Draft-09 describes unrecognized cosignatures as ignorable in its certificate verification procedure; therefore this local policy choice should not be mistaken for universal interoperability behavior. The witness quorum is only a local policy check and does not ensure public availability, durable storage, or independent witness operation.

## Verification and limitations

Tests cover valid and invalid ranges, empty and non-power-of-two trees, proof truncation and extension, tampering, both signature algorithms, checkpoint authentication, unknown cosigners, quorum failures, and witness consistency. The MTC draft remains work in progress. This code has not been checked against the draft's full appendix test-vector suite or interoperability-tested with an independent implementation. It does not implement consistency across stored/restarted processes, key persistence or rotation, SQLite, certificate construction, landmark distribution, or Streamlit integration.
