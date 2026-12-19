# Merkle Tree design

## Scope

This module implements SHA-256 Merkle Tree Hashes and inclusion proofs based on Sections 2.1.1 and 2.1.3 of [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1). It does not implement the complete RFC 9162 Certificate Transparency protocol or the complete MTC protocol. Certificate issuance, signatures, and consistency proofs are out of scope.

## Merkle Tree hashes

A Merkle Tree is a binary tree whose leaves commit to ordered data entries and whose internal nodes commit to their child hashes. With SHA-256, the empty tree root is `SHA256(b"")`. A leaf containing entry `data` is `SHA256(b"\x00" + data)`. An internal node with child hashes `left` and `right` is `SHA256(b"\x01" + left + right)`.

The distinct `0x00` and `0x01` prefixes provide domain separation: leaf input and internal-node input occupy different hash domains. This prevents an entry from being interpreted as a node preimage in the same way, supporting second-preimage resistance as described by RFC 9162.

## Shape for non-power-of-two sizes

For more than one entry, the tree splits at the largest power of two strictly less than the entry count. It recursively hashes the left and right slices and combines their hashes with the internal-node function. For example, five entries split into a four-entry left subtree and a one-entry right subtree. Entries are never padded, and the resulting tree need not be balanced. The ordered entry count uniquely determines the shape.

`MerkleTree` retains the ordered byte entries. Its `root_hash` property computes the RFC-defined hash recursively; `append` adds a new entry. Non-byte entries are rejected instead of being coerced.

## Inclusion proofs

An inclusion proof is the shortest ordered list of sibling subtree hashes needed to reconstruct the root from one leaf. Proof generation descends through the same canonical splits as tree construction and appends the hash of the sibling subtree at each step.

Verification starts with the domain-separated hash of the supplied leaf data. It combines each proof node on the left or right according to the leaf index and the current tree size, following the RFC 9162 Section 2.1.3.2 algorithm. It accepts only when the path is fully consumed at the expected tree height and the reconstructed digest exactly matches the expected root. Invalid indexes, malformed hashes, truncated paths, and extra nodes fail verification.

An inclusion proof demonstrates that an entry is committed by a particular root. By itself, it does not establish that the root is trustworthy; an application needs a separate way to authenticate or trust the root (for example, an authenticated signed tree head in a transparency system).
