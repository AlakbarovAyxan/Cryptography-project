# Performance and Authentication Overhead Evaluation of Merkle Tree Certificates

## A Comparative Study of ECDSA P-256, ML-DSA-44, and Landmark-Relative Verification

**MTC Lab Master's course project**  
**Experimental run:** `20261218T161225Z-68b22eb8`  
**Prepared:** 18 December 2026

## 1. Abstract

Merkle Tree Certificates (MTCs) combine certificate-related data with authenticated inclusion in a Certificate Authority's (CA's) append-only log. This project evaluates an educational Python prototype implementing selected MTC concepts: ECDSA P-256 and ML-DSA-44 signatures, RFC 9162-style Merkle inclusion proofs, signed checkpoints and witness cosignatures, standalone evidence bundles, and landmark-relative verification using locally trusted subtree state. The study asks how signature choice and reusable landmark setup affect authentication size and verification work, and whether malformed or tampered evidence fails closed in the prototype.

The final benchmark used 30 timed repetitions and 5 separate warm-ups at tree sizes 100, 1,000, and 10,000. At 10,000 leaves, the direct ECDSA and ML-DSA compact envelopes measured 386 and 5,166 bytes respectively. A standalone MTC bundle with its separately counted trust configuration measured 11,498 bytes. Landmark-relative evidence plus a one-time trusted setup measured 8,093 bytes for one use; the defined accounting model reduced this to 1,254 bytes per authentication at 100 reuses. Median warm landmark verification was 101.5 microseconds, compared with 267.1 microseconds cold. The 10,000-leaf inclusion path was 448 bytes, while this implementation's measured proof generation and verification were about 19.9 and 20.9 milliseconds. These results describe one implementation and one Windows host, not universal costs.

Adversarial tests reject the exercised alterations to entries, proofs, signatures, trust references, and serialized data. The work does not establish production security, complete X.509 validation, IETF MTC conformance, or statistical significance. Direct signature envelopes exclude certificate chains, while prototype MTC encodings are JSON rather than official MTC wire formats.

## 2. Introduction

Public-key infrastructure (PKI) commonly uses digital certificates to bind an identity to a public key. Certificate Transparency (CT) adds public append-only logs so monitors can detect unexpected issuance. Merkle Tree Certificates explore an integrated model: a CA maintains a Merkle log of certificate-related entries, while signatures, checkpoints, and inclusion evidence authenticate issuance and the log view. The current IETF working-group document is Internet-Draft `draft-ietf-plants-merkle-tree-certs-09`, revised 2 December 2026 and updated on the Datatracker 11 December 2026. It is an active Internet-Draft, not a published RFC [1].

Post-quantum migration increases interest in certificate structures that can reduce repeated transmission of large signatures and public keys. NIST's FIPS 204 standard specifies ML-DSA, a module-lattice-based digital signature algorithm [2]. The MTC design also describes landmark-relative authentication: a relying party with previously authenticated subtree state can validate later evidence with smaller per-certificate material, subject to the trust and freshness of that preloaded state [1].

MTC Lab is a course prototype for examining these ideas through a Streamlit application and independent Python modules. This report evaluates the implemented code and its saved measurements, while distinguishing them from the broader protocol and deployment model.

## 3. Research problem and motivation

Larger post-quantum public keys and signatures can increase certificate and handshake payloads. A tree-based log can let individual clients authenticate membership using a path of sibling hashes, whose size grows logarithmically with the number of leaves. Reusable signed checkpoints and trusted landmarks may shift work and bytes from each authentication to setup performed less frequently.

The trade-off is not captured by comparing a single signature length with a complete certificate. Authentication requires key and trust material, signed statements, inclusion and consistency proofs, and possibly a certificate chain. A useful prototype evaluation must state exactly which objects are included in each count. It must also separate cold landmark validation from warm verification after trusted state is installed.

The implementation problem is similarly layered. A Merkle proof establishes that a leaf is consistent with a supplied root. It does not by itself establish which CA signed that root, whether the checkpoint is current, or whether the signing key is trusted. The application must authenticate these statements and fail closed when any required relationship is absent.

## 4. Objectives and research questions

The project has four objectives:

1. Implement modular prototype components for direct ECDSA P-256 and ML-DSA-44 signatures, MTC log entries, Merkle inclusion evidence, signed checkpoints, cosigners, and landmark-relative verification.
2. Measure public-key, signature, proof, and complete-accounting payload sizes alongside signing, verification, proof, and landmark setup times.
3. Evaluate the effect of cold versus warm landmark verification and explicit setup reuse.
4. Exercise fail-closed behavior against a defined set of malformed, tampered, and untrusted evidence cases.

The research questions are:

- **RQ1:** How do measured signature sizes and prototype authentication payload sizes compare among the implemented direct-signature and MTC approaches?
- **RQ2:** How do inclusion-proof size and proof-operation times vary as the tested tree size increases?
- **RQ3:** How does landmark setup reuse affect measured verification time and accounted payload per authentication?
- **RQ4:** Which classes of evidence tampering and trust failures are rejected by automated tests, and what remains outside their scope?

## 5. Background and related work

### 5.1 Merkle trees and Certificate Transparency

A Merkle tree hashes leaves and then combines child hashes until it obtains a root hash. An inclusion proof supplies the sibling hashes needed to recompute the root for one leaf. Domain separation between leaf and internal-node hashing prevents the same byte string from being interpreted ambiguously in both roles. RFC 9162 defines the Merkle Tree Hash construction and inclusion and consistency proofs used by Certificate Transparency v2 [3]. MTC Lab's Merkle package implements the corresponding RFC 9162 hash and inclusion-proof approach; its complete certificate and evidence formats remain prototype-specific.

A root hash does not, by itself, uniquely encode the number of leaves. Tree size must be carried in authenticated context. The prototype's MTC verifier checks proof dimensions against the signed subtree and checkpoint. A caller using the generic Merkle proof function alone must authenticate both the root and relevant tree size.

### 5.2 Merkle Tree Certificates and landmarks

The MTC Internet-Draft describes certificate entries, CA-signed views, transparency cosigners, inclusion proofs, checkpoints, and optional landmark-relative certificates [1]. A landmark identifies a tree size and expiration. Previously verified landmark subtrees can serve as local trust state, allowing an entry inclusion proof to avoid transmitting a per-entry CA signature and full signed setup on each later authentication. This reduces repeated payload only by moving trust, freshness, and distribution work into the setup path.

The prototype implements selected concepts with local model classes and JSON codecs. It does not implement all extensions, identifiers, path processing, transport encodings, registry behavior, lifecycle requirements, or security requirements in the draft. No complete conformance assessment was performed.

### 5.3 ECDSA and ML-DSA

ECDSA P-256 is a widely deployed elliptic-curve signature scheme. FIPS 186-5 specifies approved digital signature algorithms including ECDSA [4]. ML-DSA is standardized in NIST FIPS 204 [2]. The prototype calls the installed `cryptography` provider APIs rather than implementing either algorithm itself. The benchmark compares their signatures over the same fixed challenge, but does not compare complete PKI workflows or make a claim about post-quantum security beyond the standard's stated context.

## 6. System architecture and implementation

The code is organized as a Python `src` package:

- `crypto` exposes signature-provider interfaces and ECDSA P-256 and ML-DSA-44 adapters.
- `merkle` implements RFC 9162-style hashing, tree construction, and inclusion proofs.
- `ca` contains certificate-related log models, serialization, an append-only in-memory issuance log, checkpoints, cosigners, subtree consistency, and landmark allocation.
- `client` contains standalone bundle parsing and verification, trusted-subtree storage, and landmark-relative evidence and verification.
- `benchmarks` constructs fixtures, times existing operations, saves raw CSV and grouped summaries, and derives PNG figures.
- The Streamlit UI in `app.py` and `pages/` invokes application-layer orchestration in `application.py`.

The UI creates a TBS certificate log entry containing issuer, subject, validity, subject public-key algorithm, and a hash of the subject public-key information. This is not a complete X.509 certificate and the application does not implement full certificate-chain validation. Its CA and witness state and signing handles are generated in memory per app session. The witness is a distinct key and code object but runs in the same process, so it is not operationally independent.

Standalone verification checks entry decoding, inclusion, subtree/checkpoint consistency, cosigner signatures, CA identity, and witness quorum against an explicit local trust policy. Landmark-relative evidence omits the trust configuration; verification finds an active matching subtree in a local `TrustedSubtreeStore`. Both evidence formats are canonical prototype JSON, not the IETF wire format.

## 7. Experimental methodology

### 7.1 Configuration and environment

The final run, `20261218T161225Z-68b22eb8`, used 30 measured repetitions after 5 warm-ups. It tested tree sizes 100, 1,000, and 10,000 and amortization counts 1, 10, and 100. Warm-ups were not included in the requested measured sample count. Run artifacts include the machine-readable configuration, environment, raw measurements, summary groups, and charts under `data/benchmarks/run-20261218T161225Z-68b22eb8/`.

Recorded environment: CPython 3.15.0, Windows 11 build 26300, `cryptography` 51.0.1, Streamlit 1.68.0, Pillow 13.0.0, and 16 logical CPUs. CPU model and Git commit were unavailable. The project has no Git metadata. The previous run with two repetitions is preserved as a benchmark pipeline check; it is not mixed into the final results.

### 7.2 Timed operations and payload boundaries

The benchmark uses `time.perf_counter_ns()` and reports the median and nearest-rank p95. Verification samples count only when verification succeeds. Keys and tree fixtures are prepared outside the timed signature operations. Direct ECDSA and ML-DSA measurements use compact JSON envelopes containing an algorithm label, a fixed message, DER SubjectPublicKeyInfo, and the signature. These envelopes do not include X.509 certificates or trust chains.

Standalone MTC payload size is the serialized prototype bundle plus a separately counted CA/witness trust representation. Its evidence signing measurement covers CA and witness subtree signatures. Checkpoint signing is measured separately because signed checkpoints may be reused. Landmark-relative payload size includes the serialized evidence and trusted setup representation, including checkpoint/subtree state and trust anchors. This setup is normally provisioned and cached rather than sent for every certificate.

Cold landmark verification includes populating trusted subtrees and then parsing and verifying evidence. Warm verification performs the same evidence parsing and verification with the trusted state already installed. Amortized time is calculated as one setup sample divided by reuse count plus one warm sample. Amortized bytes divide the setup representation by reuse count and add one evidence payload. Those are explicit models, not batch-throughput measurements.

The proof-size metric counts only 32-byte sibling hashes, excluding leaf data, root, and serialization metadata. Proof timing measures the current implementation's tree operation, not an optimized incremental data structure.

### 7.3 Statistical treatment

Thirty repeated observations allow a more useful median and p95 than the initial two-sample run. No confidence intervals, hypothesis tests, bootstrap analysis, or cross-host replication were performed. The p95 is a nearest-rank estimate and remains coarse with 30 observations. No statistical-significance claim is made.

## 8. Experimental results

### 8.1 Signature and payload comparison

**Table 1. Authentication material and payload at 10,000 leaves. Byte counts are exact prototype measurements; timings are median (p95) in microseconds.**

| Approach | Public-key or trust bytes | Signature bytes | Complete accounted payload bytes | Signing time | Verification time |
|---|---:|---:|---:|---:|---:|
| ECDSA P-256 direct envelope | 91 | 71 (72 p95) | 386 | 29.2 (31.0) | 80.2 (88.8) |
| ML-DSA-44 direct envelope | 1,334 | 2,420 | 5,166 | 80.8 (215.2) | 48.4 (51.8) |
| Standalone MTC bundle | 1,425 | 4,982 (4,983 p95) aggregate | 11,498 | 110.2 (212.2) evidence; 144.8 (276.2) checkpoint | 463.7 (555.0) |
| Landmark-relative | 1,425 trusted keys/setup basis | 0 per-certificate | 8,093 with one-time setup | no per-certificate signature | 267.1 (292.0) cold; 101.5 (109.8) warm |

The direct ECDSA envelope is smaller than the direct ML-DSA envelope in this fixture, largely reflecting the public-key and signature encodings. The standalone MTC complete payload is larger than either direct envelope because it includes structured entry, proof, subtree, consistency, checkpoint, cosignature, and trust information. This is not a like-for-like certificate chain comparison: direct envelopes exclude certificate and trust-chain data.

![Figure 1. Public-key sizes at 10,000 leaves, in bytes.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/public_key_sizes.png)

![Figure 2. Signature bytes at 10,000 leaves, in bytes. The landmark row has no per-certificate signature; its trusted setup is counted separately.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/signature_sizes.png)

![Figure 3. Complete authentication payload sizes under the explicitly defined prototype serialization boundaries, in bytes.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/complete_payload_sizes.png)

The landmark complete-payload value includes the whole setup once. At 100 uses, the amortized accounting falls to 1,254 bytes per authentication (Table 2). The reduced per-use number depends on setup being trusted, available, and reused; it does not mean the underlying setup disappears.

### 8.2 Merkle proof size and scaling

**Table 2. Inclusion proof and operation measurements by tree size. Proof size is bytes; times are median (p95) milliseconds.**

| Leaves | Inclusion path bytes | Generation time | Verification time |
|---:|---:|---:|---:|
| 100 | 224 | 0.170 (0.191) | 0.184 (0.211) |
| 1,000 | 320 | 1.856 (2.409) | 1.847 (2.067) |
| 10,000 | 448 | 19.909 (21.169) | 20.898 (22.475) |

Proof byte size rises in 32-byte sibling increments and remains below 0.5 KiB at 10,000 leaves. The observed proof-operation times, by contrast, increase by roughly two orders of magnitude from 100 to 10,000 leaves. The code recursively recomputes subtree hashes, so these observed times reflect implementation work that grows with much of the fixture, rather than only the logarithmic number of sibling nodes.

![Figure 4. Inclusion proof size by tree size, in bytes.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/inclusion_proof_sizes.png)

![Figure 5. Median proof generation and verification time by tree size, in nanoseconds.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/proof_generation_times.png)

### 8.3 Cold, warm, and amortized landmark verification

**Table 3. Landmark costs at 10,000 leaves. Time is microseconds; payload is bytes per authentication under the amortization model.**

| State or reuse count | Verification median (p95) | Accounted payload |
|---|---:|---:|
| Cold, including trusted setup | 267.1 (292.0) | — |
| Warm, trusted setup already available | 101.5 (109.8) | — |
| Setup reused once | 249.6 (276.9) amortized | 8,093.0 |
| Setup reused 10 times | 116.6 (124.1) amortized | 1,875.8 |
| Setup reused 100 times | 102.9 (111.2) amortized | 1,254.1 |

The cold-to-warm median difference reflects trusted subtree setup being included only in the cold path. The warm verifier still parses evidence, looks up trust state, checks expiration and validates the inclusion proof. At higher reuse counts, the modeled amortized time approaches warm verification, and the one-time setup bytes contribute less to each authentication. This result is conditional on valid setup distribution and persistence, which the in-memory demo does not provide operationally.

![Figure 6. Cold versus warm landmark verification, in nanoseconds.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/landmark_cold_warm_times.png)

![Figure 7. Modeled amortized landmark verification by setup reuse count, in nanoseconds.](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/landmark_amortization_time.png)

### 8.4 Run completeness

The final run contains 4,260 raw rows across 135 grouped metrics. It recorded 3,900 successful and 360 unavailable values, with zero failed observations. Unavailable private-key size rows are intentional: no private key serialization API was called. The prior 2-repetition run remains in its own directory as a pipeline validation record.

## 9. Security evaluation

The dedicated `tests/test_security_evaluation.py` suite covers altered certificate-related entries, inclusion siblings and proof dimensions, checkpoint roots, CA and witness signatures, malformed and noncanonical JSON, base64 errors, unknown fields, invalid hash lengths, malformed signatures, small-tree boundaries, oversized uploads, untrusted or stale landmarks, attempted evidence-supplied trust data, and session key-state separation. Existing component tests additionally exercise unknown cosigners and CA identities, unsupported algorithms, witness quorum, checkpoint timestamps and consistency, trusted subtree setup, and Streamlit malformed uploads.

In the final test suite, the tested tampering and malformed-input cases failed closed: constructors/parsers/verification raised a validation error, lower-level proof verification returned false, or Streamlit rendered an error without a successful-verification message. The tests do not establish resistance to untested attacks, memory or timing side channels, dependency compromise, multi-process races, or operational key theft.

One test clarified an important security boundary: generic Merkle proof verification does not authenticate a unique tree size from the root alone. The higher-level MTC verifier checks the proof's range and size against the signed subtree and checkpoint. This binding passed the adversarial test. It would be unsafe to infer the same property from the low-level Merkle primitive without an authenticated size statement.

**Table 4. Final automated checks.**

| Check | Result |
|---|---|
| Complete pytest suite | 180 passed in 5.73 seconds |
| Dedicated security suite | 15 passed |
| Ruff lint | Passed |
| Ruff format check | Passed |
| Streamlit AppTest pages and error behavior | Passed in full pytest suite |
| Package and application imports | Passed |
| Noninteractive Streamlit server smoke test | Started successfully |

The security scope and untested areas are enumerated in [`security-evaluation.md`](security-evaluation.md). No test result is presented as proof that the system is secure.

## 10. Discussion

The results answer RQ1 with a clear payload boundary distinction. ML-DSA-44 is larger than ECDSA P-256 in the direct envelope, while MTC bundles add multiple authentication and trust objects. Comparing the 386-byte ECDSA envelope to an 11,498-byte standalone bundle does not isolate a cryptographic algorithm effect; it compares different protocol content. The direct ML-DSA envelope also excludes a certificate chain, and the MTC trust representation is counted separately.

For RQ2, proof-path size is consistent with logarithmic path length: 224, 320, and 448 bytes for the measured sizes. The prototype's proof operation timings do not follow that compactness because the current tree routines recursively hash subtrees. An incremental or cached tree could reduce implementation overhead, but changing it was outside this evaluation milestone.

For RQ3, reuse lowers the modeled cost of landmark setup. The cold median is 267.1 µs and the warm median is 101.5 µs. At 100 reuses, the defined amortized median is 102.9 µs and payload accounting is 1,254 bytes per authentication. The model assumes an authenticated setup is available and reusable; storing and distributing that setup securely are separate system requirements.

For RQ4, the adversarial suite and prior component tests cover important protocol boundaries, including signatures, proof metadata, trust anchors, quorum, strict encodings, and application errors. Test coverage is not exhaustive and does not provide a formal argument. The same-process CA and witness, ephemeral state, and absence of independent monitors limit what a successful test means.

## 11. Limitations

1. **Single environment:** One Windows host and one Python/crypto backend were measured. CPU model was unavailable; other machines may have materially different timings.
2. **No significance analysis:** Thirty samples improve descriptive summaries, but there are no confidence intervals, statistical tests, or cross-host replications.
3. **Python prototype:** Tree operations recompute hashes recursively; data structures and serialization are not optimized production implementations.
4. **Prototype encodings:** JSON byte lengths do not represent DER, TLS, or official IETF MTC wire encodings.
5. **Unequal payload semantics:** Direct signature envelopes exclude X.509 chains and revocation material. MTC payloads include proof and trust structures. Their sizes answer a declared accounting question, not a universal handshake comparison.
6. **No full chain validation:** The UI creates certificate-related TBS log entries and does not implement complete X.509 certification path validation.
7. **In-memory application:** CA, witness, log, and trusted subtree state are session-local and non-durable. The witness does not operate independently.
8. **Security scope:** The evaluation is an automated adversarial test suite, not a code audit, formal proof, fuzzing campaign, deployment assessment, or production threat model.
9. **Draft status:** The referenced MTC specification is an evolving Internet-Draft. This project has not verified every normative requirement and does not claim full draft conformance.

## 12. Conclusion and future work

This project delivered a modular educational application and measured the current implementation under a repeatable 30-repetition configuration. The data show compact Merkle paths, larger post-quantum signatures, and a strong modeled amortization effect when landmark setup is reused. They also show that the present proof implementation's runtime scales much less favorably than its proof byte length. Strict parsing and explicit trust inputs let the prototype reject the tested malformed and tampered evidence cases.

Future work should first optimize and independently benchmark Merkle tree construction and proof verification. A next protocol step is to compare standards-aligned wire encodings and full end-to-end certificate authentication with a carefully specified baseline. Broader evaluation should repeat measurements across machines and backends, include confidence intervals, and define workload distributions. Security work should add fuzzing, independent review, formal protocol analysis, durable trusted-state provisioning, and a genuinely independent witness deployment. Full X.509 path validation, revocation behavior, deployment hardening, and a draft-conformance matrix would be separate milestones.

## 13. References

1. David Benjamin, Devon O'Brien, Bas Westerbaan, Luke Valenta, and Filippo Valsorda. “Merkle Tree Certificates.” IETF Internet-Draft `draft-ietf-plants-merkle-tree-certs-09`, December 2026. Active working-group draft; latest revision 2 December 2026. [Datatracker record](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/09/).
2. National Institute of Standards and Technology. *Module-Lattice-Based Digital Signature Standard*. FIPS PUB 204, 13 August 2024. [NIST publication page](https://csrc.nist.gov/pubs/fips/204/final), [PDF](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf).
3. B. Laurie, A. Langley, and E. Kasper. *Certificate Transparency*. RFC 6962, June 2013. [RFC Editor](https://www.rfc-editor.org/rfc/rfc6962).
4. National Institute of Standards and Technology. *Digital Signature Standard (DSS)*. FIPS PUB 186-5, February 2023. [NIST publication page](https://csrc.nist.gov/pubs/fips/186-5/final).
5. B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021. [RFC Editor](https://www.rfc-editor.org/rfc/rfc9162).

## Reproducibility appendix

From the activated project environment, reproduce the benchmark workload with:

```powershell
python -m mtc_lab.benchmarks.cli --repetitions 30 --warmups 5 --tree-sizes 100,1000,10000 --amortization-counts 1,10,100 --output-root data/benchmarks
```

Run all tests and code checks with:

```powershell
pytest
ruff check .
ruff format --check .
```

The final saved raw data and summaries are part of the repository under `data/benchmarks/run-20261218T161225Z-68b22eb8/`. Repeating a benchmark creates a new run ID and should not replace that recorded run.
