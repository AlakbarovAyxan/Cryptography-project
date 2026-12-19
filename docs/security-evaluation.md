# Security evaluation

## Scope and interpretation

This document records adversarial checks performed against the educational MTC Lab prototype. A passing test means the specific input or state transition was rejected in the tested environment. It is not a proof of security, a production readiness assessment, a formal protocol analysis, or evidence of complete conformance to the current MTC Internet-Draft.

The dedicated suite is `tests/test_security_evaluation.py`. Existing tests in `test_standalone_bundle.py`, `test_landmarks.py`, `test_checkpoints.py`, `test_subtrees.py`, and `test_streamlit_application.py` cover complementary trust and application cases. The full final test result is recorded in `final-benchmark-results.md` and the research report.

## Security test matrix

| Area | Attack or failure simulated | Expected and observed behavior | Relevant automated checks |
|---|---|---|---|
| Entry and inclusion | Replace a certificate-related log entry, sibling hash, or proof metadata while retaining the old authentication | Bundle construction or verification rejects the inconsistency; no success report is returned | `test_tampered_entry_hash_leaf_proof_and_checkpoint_fail_closed`, `test_bundle_verifier_binds_proof_size_to_signed_subtree` |
| Checkpoint and signatures | Alter a checkpoint root or a CA/witness signature | Model validation or signature verification raises `ValueError` | Same tests; existing `test_tampered_bundle_evidence_is_rejected` |
| JSON and encodings | Empty, truncated, non-object, noncanonical, invalid base64, unexpected field, malformed signature, invalid digest length | Strict decoder rejects the input; generic Merkle verifier returns false for invalid lengths and indices | `test_malformed_noncanonical_or_empty_bundle_is_rejected`, `test_bundle_schema_rejects_bad_base64_and_unexpected_fields`, `test_invalid_hash_lengths_and_signature_encoding_fail_closed` |
| Trust policy | Unknown signer, invalid cosignature, insufficient witness quorum, unsupported algorithm | Verification fails with an exception; bundle cannot define the trusted keys | Existing `test_unknown_cosigner_and_missing_subtree_quorum_fail_closed`, `test_unknown_ca_identity_and_unsupported_signature_algorithm_are_rejected`, checkpoint/cosigner tests |
| Landmark trust | Supply an unknown landmark identifier or an extra trusted-root field; verify expired reference | Lookup or strict parser rejects; uploaded evidence cannot add trusted subtree configuration | `test_landmark_evidence_cannot_supply_trust_or_name_a_stale_landmark`, `test_landmark_relative_evidence_cannot_add_trust`, trusted-store tests |
| Merkle boundaries | Empty tree, one-to-eight leaves, first/last positions, wrong index, malformed path, altered sibling | Empty root is defined but an empty tree has no inclusion proof; generated non-empty proofs verify and altered/invalid proofs fail | `test_merkle_small_tree_boundaries_and_wrong_size_index_or_sibling_reject`, Merkle proof tests |
| Tree-size binding | Keep a root and path while changing proof size metadata | Generic root verification alone can accept some different sizes because tree size is not included in the hash; MTC bundle verification separately binds proof size to the authenticated subtree | `test_bundle_verifier_binds_proof_size_to_signed_subtree` |
| Upload boundary | Submit an evidence object larger than the documented 8 MiB limit | Application decoding rejects it before parsing | `test_application_upload_size_limit_rejects_oversized_evidence` |
| Streamlit failure handling | Upload invalid JSON through the verification page | UI reports an error without crashing or showing a successful verification | Existing `test_malformed_upload_is_rejected_by_ui_without_crashing` |
| Session and key handling | Create two application states and inspect their representation | Fresh CA public keys differ; session state representation omits private key-pair fields | `test_application_sessions_have_distinct_keys_and_hide_key_objects_from_repr` |

## Properties directly exercised

The tests exercise the canonical prototype JSON decoders, structural model validation, proof generation and verification, signature verification using the configured cryptography providers, witness quorum enforcement, trusted subtree lookup and expiration, the application upload size check, and Streamlit's malformed-upload path. The final suite includes these tests alongside earlier component and app tests.

The main fail-closed paths raise an exception or return false before the UI can report verification success. The Streamlit malformed-upload test confirms an error is surfaced and the app does not crash. The prototype represents success as separate booleans for certificate authenticity and transparency; callers must check both for the intended combined result.

## Design support and limits

The code keeps signing-key handles in per-session server-side state and omits those fields from the state object's representation. The application stores its log, checkpoint and trusted subtrees in process memory. This design helps isolate ordinary Streamlit sessions in the demo; it does not provide durable storage, multi-process consistency, hardware-backed keys, or operational key protection.

The witness is instantiated in the same application process with a separately generated key. It is not an independent organization, machine, or administrative trust domain. A compromise of the process can therefore compromise the demonstration's CA and witness roles together.

Landmark evidence contains identifiers and an inclusion proof, not trusted checkpoint hashes or trust anchors. The verifier obtains matching subtree state from a local `TrustedSubtreeStore`. However, provisioning and distribution of that store are outside the evidence protocol and are not independently exercised as a production service.

The tree-size boundary test documents an important Merkle property: a Merkle root commits to ordered leaf hashes but does not itself encode a unique count. The generic inclusion proof verifier therefore cannot be treated as authenticating the tree size on its own. In the MTC bundle path, proof dimensions are checked against the signed subtree and checkpoint. This binding is tested. Consumers of the lower-level Merkle primitive must authenticate size and root through an appropriate signed statement.

## Not evaluated

- Formal security proof, symbolic protocol analysis, fuzzing at scale, coverage-guided fuzzing, or independent code audit.
- Side-channel resistance, timing leakage, memory erasure, malicious dependency/build supply chain, or hostile operating-system behavior.
- Browser-origin, CSRF, proxy, deployment-secret, rate-limit, or multi-user infrastructure hardening.
- Independent witness operation, gossip between monitors, durable append-only storage, disaster recovery, or trusted update distribution.
- Full X.509 path validation, name constraints, revocation, policy processing, or certificate-chain authentication.
- Official IETF MTC wire encodings or complete normative conformance.
- Private-key persistence/export, rotation, backup, HSM, or compromise recovery.

No concrete vulnerability was found in the exercised cases after correcting the test to reflect that generic Merkle roots do not encode tree size. That finding is handled by the MTC verifier's signed-subtree metadata binding and is not reported as an implementation defect.
