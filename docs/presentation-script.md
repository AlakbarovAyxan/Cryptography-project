# Presentation script

Planned for a 10–15 minute presentation. The slide outline corresponds to the accompanying PowerPoint file.

## Slide 1 — Performance and Authentication Overhead of Merkle Tree Certificates

Introduce MTC Lab as an educational prototype. Explain that this presentation compares measured prototype paths, not deployed certificate standards. Mention the two signature families and the landmark reuse question.

## Slide 2 — Why study this problem?

Post-quantum signatures can carry substantially more key and signature bytes. Merkle inclusion proofs offer a compact way to demonstrate that a certificate-related entry belongs to a logged tree. The full authentication cost also includes trust and signed checkpoint data, so a signature-size comparison by itself is incomplete.

## Slide 3 — Questions and scope

State the four questions: direct versus MTC payloads, proof scaling, landmark reuse, and fail-closed behavior. Clarify that the application produces TBS certificate-related records, not complete X.509 certificates, and that direct signature envelopes exclude a certificate chain.

## Slide 4 — What an MTC proof demonstrates

Walk through the relationship: an entry is hashed into a Merkle tree, an inclusion path reconstructs the root, and a CA-signed checkpoint and witness cosignature authenticate the view under configured trust. An inclusion proof alone does not authenticate the CA or establish a unique tree size.

## Slide 5 — Prototype architecture

Describe the modular `crypto`, `merkle`, `ca`, and `client` packages and Streamlit front end. Standalone evidence carries proof and signed structures. Landmark-relative evidence uses locally trusted subtree state. The CA and witness are separate keys but live in one process.

## Slide 6 — Implemented authentication paths

Explain that ECDSA P-256 and ML-DSA-44 use the installed `cryptography` backend. Standalone evidence includes entry, subtree, consistency and inclusion information, plus signatures. Landmark evidence omits a per-certificate signature but relies on trusted setup already accepted by the client.

## Slide 7 — Experimental method

Give run ID `20261218T161225Z-68b22eb8`, 30 measured repetitions, 5 warm-ups, and sizes 100, 1,000, and 10,000. Measurements ran on one Windows 11 / CPython 3.15 host. Explain that medians and p95 are descriptive, with no significance analysis. The direct message envelope excludes an X.509 chain.

## Slide 8 — Signature size is not payload size

At 10,000 leaves, ECDSA and ML-DSA direct envelopes are 386 and 5,166 bytes. Standalone MTC is 11,498 bytes under the accounting convention that includes its proof and separate trust keys. This is not a like-for-like certificate chain comparison. The landmark path accounts for 8,093 bytes when its full setup is counted once.

## Slide 9 — Proofs and tree-size scaling

Proof paths are 224, 320, and 448 bytes at 100, 1,000, and 10,000 leaves. The observed 10,000-leaf proof generation and verification take about 19.9 and 20.9 ms. That reflects the recursive recomputation in this prototype, not a lower bound for Merkle verification.

## Slide 10 — Landmark setup reuse

Cold verification has a 267.1 µs median; warm verification has a 101.5 µs median. With 100 reuses, the modeled median is 102.9 µs and 1,254 bytes per authentication. The model divides one setup cost across uses; it is not a batch benchmark and assumes trusted state is already provisioned.

## Slide 11 — Security evaluation and limits

Summarize tampering, malformed JSON, signature and trust failures, quorum, tree boundaries, oversized uploads, and stale/unknown landmarks. The tested cases reject or fail closed. These tests are not a formal proof or production audit. State that the same-process witness and in-memory state are demo assumptions.

## Slide 12 — Conclusion and future work

Conclude that proof bytes are compact, post-quantum direct envelopes are larger in this setup, and landmark reuse shifts costs into setup. The current Python tree operations are a performance bottleneck. Next steps are optimized tree structures, standards-aligned wire-format comparison, multi-host experiments with uncertainty analysis, independent witnesses, durable trust provisioning, and broader security review.

## Suggested timing

| Slides | Approximate time |
|---|---:|
| 1–3, motivation and questions | 2 minutes |
| 4–6, model and architecture | 3 minutes |
| 7–10, experiment and findings | 5 minutes |
| 11–12, security and conclusion | 2–3 minutes |
