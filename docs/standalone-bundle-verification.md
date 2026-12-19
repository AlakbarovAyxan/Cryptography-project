# Standalone MTC Evidence Bundle and Client Verification

## Draft used and conformance boundary

The current IETF Datatracker page lists **draft-ietf-plants-merkle-tree-certs-09**, last updated 2026-12-11, with the latest revision dated 2026-12-02. This milestone refers to the published `-09` text, especially Sections 4.3–4.4 (subtree proofs), 5.3 (cosigner signatures), 6.1–6.3 (certificate inputs and standalone certificates), and 7.2–7.3 (verification and cosigner policy). The draft remains an Internet-Draft and can change.

This project's `StandaloneMTCBundle` is an **educational evidence container**, not an official MTC certificate or a conforming encoding of the draft's `MTCProof`. The draft's standalone profile puts a subtree inclusion proof and zero-timestamp subtree signatures in an X.509 certificate; this prototype instead carries the full serialized entry, its proof, a signed subtree, the full-tree signed checkpoint, and a consistency proof linking that subtree to the checkpoint. It does not construct an X.509 certificate, perform X.509 path validation, cover the draft's issuance interval with two subtrees, or implement landmark-relative certificates.

## Bundle structure

The top-level JSON object has a format identifier and version, and contains:

| Field | Contents |
| --- | --- |
| `entry_data` | Canonical prototype JSON log-entry bytes, base64 encoded. The entry includes the certificate-related fields committed to the log, not a complete X.509 certificate. |
| `entry_index` | Absolute zero-based index of this entry in its issuance log. |
| `subtree` | Log origin, aligned half-open `[start, end)` range, source tree size, and subtree SHA-256 hash. |
| `inclusion_proof` | Absolute entry index, matching range and tree size, and ordered subtree inclusion path. |
| `subtree_cosignatures` | CA and any required witness signatures over the zero-timestamp `CosignedSubtree` for the stated subtree. |
| `subtree_consistency_proof` | Proof that the selected subtree hash is consistent with the checkpoint's full-tree root. |
| `checkpoint` | Complete tree size, root, log origin, and timestamped CA/witness signatures. |
| `previous_checkpoint`, `checkpoint_consistency_proof` | Optional pair proving the checkpoint advances a previously authenticated view. They must either both appear or both be absent. |

The container uses UTF-8/ASCII JSON, sorted keys, compact separators, canonical base64, and a strict 8 MiB limit. Parsing rejects duplicate keys, unknown or missing fields, unsupported versions, malformed values, and non-canonical encodings. It contains only public evidence and signatures. Trust policy public keys are configured separately; private keys are never serialized.

Both this outer JSON and the existing JSON log-entry codec are prototype formats. `CosignedSubtree.encode()` uses the draft's TLS presentation encoding for signature input, but the outer container is not TLS, DER, or the draft's X.509 `MTCProof`.

## Verification sequence

`StandaloneBundleVerifier` performs these checks independently of Streamlit:

1. Parse the strict bundle format and validate the entry using the existing MTC log-entry model and canonical entry codec.
2. Check the trusted CA/log-origin relationship and that all declared proof ranges and indices agree.
3. Verify the entry's subtree inclusion path. This proves inclusion only; it does not establish trust.
4. Verify that the selected subtree reconstructs to the checkpoint's full-tree root.
5. Verify the zero-timestamp subtree signatures against explicitly configured trusted public keys, requiring the CA and configured witness quorum.
6. Verify timestamped complete-checkpoint signatures and the configured checkpoint quorum.
7. If a prior checkpoint is included, authenticate it and verify the supplied consistency proof before accepting the new view.
8. Reject timestamps too far in the future (300 seconds of skew by default). Historical checkpoints have no maximum-age rule; callers should choose freshness policy for their application.

The result reports entry integrity, inclusion, subtree authenticity, checkpoint authenticity, CA authenticity, witness quorum, and historical checkpoint consistency separately. Its `certificate_authenticity` summary is true only after entry integrity, inclusion, subtree authentication, and CA authentication all pass; `transparency` summarizes witness quorum plus subtree-to-checkpoint consistency. The client never treats inclusion alone as certificate authenticity or transparency. This prototype's CA signature check authenticates the logged assertion; it does not verify the subject's possession of the subject private key, certificate validity at a requested time, revocation, or an X.509 issuer chain.

## Usage example

This example shows the library flow with an ephemeral development key. Real deployments must provision trusted keys and select an appropriate witness quorum out of band. The generated private key stays inside its provider and is not included in the bundle.

```python
from datetime import UTC, datetime

from mtc_lab.ca import AppendOnlyIssuanceLog, MTCLogEntry, MTCLogEntryType
from mtc_lab.ca.checkpoints import CosignerRole, CosignerTrustPolicy, TrustedCosigner
from mtc_lab.ca.cosigners import CACosigner
from mtc_lab.ca.models import (
    CertificateValidity,
    TBSCertificateLogEntry,
    hash_subject_public_key_info,
)
from mtc_lab.ca.checkpoints import log_origin_for
from mtc_lab.client import StandaloneBundleVerifier, create_standalone_bundle
from mtc_lab.crypto import ECDSAP256Provider

ca_id = "32473.100"
origin = log_origin_for(ca_id, 1)
provider = ECDSAP256Provider()
key_pair = provider.generate_key_pair()
entry = MTCLogEntry(
    MTCLogEntryType.TBS_CERT_ENTRY,
    tbs_certificate_log_entry=TBSCertificateLogEntry(
        version=2,
        issuer=b"prototype issuer name DER",
        validity=CertificateValidity(
            datetime(2030, 1, 1, tzinfo=UTC), datetime(2031, 1, 1, tzinfo=UTC)
        ),
        subject=b"prototype subject name DER",
        subject_public_key_algorithm=b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01",
        subject_public_key_info_hash=hash_subject_public_key_info(b"prototype SPKI DER"),
    ),
)
log = AppendOnlyIssuanceLog(log_number=1)
log.append(entry)
ca = CACosigner(ca_id, log, provider, key_pair)
checkpoint = ca.sign_checkpoint()
subtree_signature = ca.sign_subtree(0, 1)
bundle = create_standalone_bundle(log, 0, (subtree_signature,), checkpoint)

trust = TrustedCosigner(
    ca.cosigner_name,
    provider.algorithm_name,
    provider.serialize_public_key(key_pair.public_key),
    CosignerRole.CA,
)
policy = CosignerTrustPolicy(ca.cosigner_name, (trust,), minimum_witnesses=0)
verifier = StandaloneBundleVerifier(policy, origin)
report = verifier.verify(bundle.to_bytes())
assert report.entry_integrity and report.merkle_inclusion
assert report.ca_authenticity and report.checkpoint_authenticity
```

The example's zero witness quorum is for local demonstration only. For transparency, configure one or more independent witnesses in both the trust policy and bundle signatures.

## Trust assumptions and limitations

- Trust comes from the caller-provided CA and witness public keys, algorithm configuration, expected log origin, and quorum. The bundle does not bootstrap trust itself.
- A CA signature establishes authenticity of the CA's subtree assertion. Witness quorum adds an independently configured transparency/consistency check; it does not guarantee durable public availability.
- A witness's first checkpoint is a bootstrap view. Later views need consistency proofs. Applications must decide when and how to obtain independent initial views.
- The container includes a signed checkpoint and connects the certified subtree to its root. If a previous checkpoint is supplied, its signature and continuity are checked too.
- ML-DSA-44 and ECDSA P-256/SHA-256 use the project's existing provider implementations. No algorithm is implemented in this milestone.
- Entry serialization is deterministic prototype JSON, rather than the draft's Section 5.2.1 textual/TLS structures. Public-key hash input is supplied as opaque SPKI DER bytes; this milestone does not construct an X.509 certificate from those inputs.
- The draft says unrecognized cosigners in certificate verification are ignored. This prototype intentionally rejects unknown cosigners in the bundle as a fail-closed local policy choice; that is stricter prototype behavior, not a draft requirement.
- No landmark-relative verification, persistence, complete certificate path/revocation validation, revocation ranges, network witness protocol, audit/monitor service, or production key management is included.

## Relevant draft sections

- §4.3–4.4: subtree inclusion and consistency proofs.
- §5.3.1–5.3.2: domain-separated `CosignedSubtree` encoding and signature semantics.
- §6.1–6.3: certificate inputs, MTC proof, and standalone certificate profile.
- §7.2–7.3: verification and trusted cosigner guidance.

Reference: [draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09).
