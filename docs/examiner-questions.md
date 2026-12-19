# Likely examiner questions and technically accurate answers

## 1. Is this a complete implementation of the IETF MTC specification?

No. It implements selected concepts using educational Python models and JSON serialization. It does not claim complete normative conformance, official wire-format compatibility, complete certificate path processing, or all draft features. The report references draft-09 and identifies the implementation boundary.

## 2. Why is the standalone MTC payload larger than the direct ECDSA or ML-DSA envelope?

The MTC value includes an entry, inclusion and consistency proofs, subtree and checkpoint signatures, and separately accounted trust material. The direct envelopes contain a fixed message, algorithm label, SPKI public key, and one signature. They exclude an X.509 certificate and issuer chain, so the numbers describe different authentication boundaries.

## 3. Why does landmark-relative evidence show zero signature bytes?

The evidence object contains an entry and proof that refers to an already trusted subtree. Its per-certificate evidence does not carry a signature. The signed checkpoint and trusted subtree material are provisioned as setup and included separately in complete or amortized payload calculations. A zero per-entry signature count does not mean the verification has no cryptographic trust basis.

## 4. What is the difference between cold and warm landmark verification?

Cold verification first authenticates and installs trusted subtree state, then parses and verifies the evidence. Warm verification performs evidence parsing and full checking against an already populated local store. In the 10,000-leaf run, medians were 267.1 µs cold and 101.5 µs warm. This is a local in-memory benchmark, not network provisioning latency.

## 5. Is the landmark amortization figure a measured batch throughput result?

No. It is an explicit accounting model: one setup measurement divided by a chosen reuse count plus one warm verification measurement. The payload model similarly divides setup bytes over reuse count. A future benchmark should implement and measure a real multi-certificate batch with setup distribution and caching.

## 6. Why do proof timings grow quickly if proof length grows logarithmically?

Proof length counts only the sibling path and grows logarithmically. The current Python implementation recursively recomputes subtree hashes and lacks an incremental or cached tree structure, so its measured work grows much faster than the path length. The numbers characterize the current code path and should motivate an optimization study.

## 7. Does an inclusion proof establish that a certificate is authentic?

No. It establishes consistency of a leaf with a root when the proof is valid. The verifier also needs an authenticated checkpoint or trusted subtree, appropriate CA trust, and in the standalone path the required witness policy. The prototype returns distinct verification dimensions for these checks.

## 8. Why did the test reveal that a proof can verify with a different tree size?

The root hash construction does not include an explicit leaf count, and some Merkle structures can yield the same root/path interpretation for different sizes. Tree size must therefore be authenticated separately. The MTC bundle verifier binds proof size and range to the signed subtree and checkpoint. The low-level generic Merkle helper is not a standalone size-authentication mechanism.

## 9. Does 30 repetitions establish that the performance differences are statistically significant?

No. Thirty repetitions yield more informative descriptive medians and p95 estimates than two observations. The project did not calculate confidence intervals or hypothesis tests and ran on only one host. It makes no statistical significance claim.

## 10. Is ML-DSA always slower or larger than ECDSA?

This experiment cannot support a universal claim. In this one backend and fixed challenge, the ML-DSA direct envelope was larger and its median signing time was higher, while its median verification time was lower than ECDSA. Results depend on platform, implementation, message, serialization, and workload.

## 11. Is the witness independent from the CA?

Only at the key and component level inside the demo. The witness has a distinct key, but it runs in the same Streamlit process and is controlled by the same application. It is not an independent organization or failure domain. A real deployment requires independently administered witness infrastructure and log-view comparison.

## 12. Does the test suite prove the prototype secure?

No. It demonstrates rejection for specific tampering and malformed-input cases and exercises component behavior. It is not a formal proof, exhaustive fuzzing, side-channel audit, dependency review, or deployment assessment. Untested attack classes are listed in the security evaluation.

## 13. Why does the prototype use JSON rather than the standard encoding?

JSON keeps the educational objects inspectable and easy to test. Its size and parsing behavior differ from official IETF encodings and production transport formats. The report therefore labels all JSON lengths as prototype measurements and does not claim wire-format size or conformance.

## 14. What does the Streamlit application actually issue?

It appends a TBS certificate-related log record with issuer, subject, validity, a subject public-key algorithm, and a hash of the subject SPKI. It does not create or validate a complete X.509 certificate chain.

## 15. What is the highest-priority next experiment?

Optimize tree construction and proof verification using cached or incremental subtree hashes, then rerun the same 30-repetition workload against the current baseline. This isolates an evident implementation bottleneck before conducting cross-host protocol-level payload and latency comparisons.
