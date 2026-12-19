# Landmark-Relative Verification

## Draft revision and scope

At implementation time, the IETF Datatracker lists **draft-ietf-plants-merkle-tree-certs-09** as the latest revision (revision dated 2026-12-02; Datatracker updated 2026-12-11). This milestone follows §§4.5.1, 6.4.1–6.4.4, and 7.4, with proof authentication from §4.4 and cosigner policy from §7.3. See the [current Datatracker record](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) and [revision -09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09).

This is prototype support for the landmark-relative proof concept. It is not complete MTC/X.509 verification or a publication protocol. The existing deterministic JSON log entry and Python evidence object remain educational formats; no TLS `MTCProof` or X.509 certificate is constructed.

## Data model and sequence rules

`Landmark(number, tree_size, expiration_time)` is immutable. Expiration is an integer Unix timestamp. `LandmarkSequence` starts with exactly `(0, 0, 0)`, appends consecutively numbered landmarks, requires strictly increasing tree sizes, and requires non-decreasing expiration times. A returned `landmarks` tuple is an immutable snapshot. The sequence rejects replacement, reordering, and invalid append attempts.

Landmark zero is never active and maps to the two empty intervals `[0,0)` and `[0,0)`. For every later landmark, `derive_landmark_subtrees` hashes the two subtrees covering the interval from the preceding tree size to the current size. The interval pair uses the draft's §4.5.1 `find_subtrees` procedure, including the left-side overhang where required. For example, `[5,13)` maps to `[4,8)` and `[8,13)`. Hashing and inclusion/consistency proofs reuse the existing Merkle tree code.

## Allocation policy

`LandmarkAllocator` accepts a maximum certificate lifetime and a time between landmarks in seconds. Call `allocate(current_tree_size, now=unix_seconds)` on a scheduled run. It uses fixed Unix-epoch time buckets, attempts at most once in a bucket, does nothing if the tree size equals the latest landmark, rejects a rollback, and otherwise appends a landmark expiring at `now + maximum_certificate_lifetime`. The explicit `now` parameter makes allocation deterministic in tests.

This implements the recommended §6.4.2 scheduling procedure. The maximum lifetime is treated as an issuance invariant: certificates issued by the CA must not outlive that configured bound. Deployments must also ensure each landmark expiration is at least the `notAfter` of every certificate entry with index below its tree size, as required by §6.4.1. The allocator has no durable schedule state; restart-safe scheduling is outside this in-memory milestone.

## Establishing trusted landmark subtrees

`TrustedSubtreeStore` is relying-party configuration, separate from incoming evidence. `add_verified_landmark` accepts a CA ID, log number, landmark, its previous landmark, the two derived subtrees, a reference checkpoint, each subtree-to-checkpoint consistency proof, and a configured `CosignerTrustPolicy`.

Before storing either subtree, the store checks the CA/log identity, consecutive landmark relationship, expiration, expected interval pair, and reference checkpoint. The reference checkpoint must identify the expected log, cover at least the landmark tree size, pass the configured CA signature and witness quorum, and not be too far in the future. Each subtree must then verify as consistent with that authenticated checkpoint. The resulting trusted record retains the reference checkpoint, consistency proof, authenticated cosigner identities, expiration, and policy name.

The store only exposes matching active entries through lookup. It rejects duplicate landmark replacement and enforces a configurable maximum number of active landmarks per CA across logs. When full, this prototype rejects new configuration; the draft says relying parties should discard newest landmarks to meet a bound, so rejection is a conservative prototype policy that preserves existing trusted state. Expired records remain in memory but are not returned as active. No persistence or publishing protocol is provided.

The draft does not define a signature format for landmark publication. The store verifies that the subtrees are consistent with a reference checkpoint accepted by the configured cosigner policy, but it cannot cryptographically authenticate the landmark number/expiration metadata itself. Applications must provision that metadata through a trusted CA configuration or authenticated update service. It must not be copied from an incoming certificate or evidence object.

## Constructing and verifying landmark-relative evidence

`construct_landmark_relative_evidence(log, entry_index, ca_id, sequence)` selects the lowest-numbered landmark whose size is strictly greater than the entry index. It derives that landmark's two subtrees from the log prefix, selects the unique interval containing the entry, and generates an inclusion proof. If no such landmark exists yet, it raises `LandmarkUnavailableError`. The evidence carries the serialized entry, index, CA/log identity, landmark number, and inclusion proof. It carries no subtree hash or cosignature, so untrusted certificate data cannot establish trust.

The independent `LandmarkRelativeVerifier`:

1. Validates the canonical log-entry representation.
2. Resolves the exact CA, log origin, landmark number, and proof interval in the relying party's trusted store.
3. Rejects missing or expired trusted landmarks and mismatched identity, size, range, or index.
4. Verifies the entry inclusion proof against the hash already trusted from the reference-checkpoint process.

No subtree cosignatures are needed in this path because the trusted subtree was previously authenticated using §7.4 reference-checkpoint and consistency evidence. Incoming evidence cannot add or replace trusted subtrees. The existing `StandaloneBundleVerifier` remains separate and continues to require its CA/witness signatures and checkpoint evidence.

## Example

```python
from mtc_lab.ca import Landmark, LandmarkSequence
from mtc_lab.ca.landmarks import LandmarkAllocator

landmarks = LandmarkSequence()
allocator = LandmarkAllocator(
    landmarks,
    maximum_certificate_lifetime=7 * 24 * 60 * 60,
    time_between_landmarks=60 * 60,
)
new_landmark = allocator.allocate(current_tree_size=1200, now=1_800_000_000)
if new_landmark is not None:
    print(new_landmark.number, new_landmark.tree_size, new_landmark.expiration_time)
```

After the CA has a reference checkpoint and the relying party has validated its cosigner signatures and the two consistency proofs, configure the trusted subtrees and use:

```python
from mtc_lab.client import (
    LandmarkRelativeVerifier,
    construct_landmark_relative_evidence,
)

evidence = construct_landmark_relative_evidence(log, entry_index, ca_id, landmarks)
result = LandmarkRelativeVerifier(trusted_subtrees).verify(evidence, now=unix_time)
assert result.certificate_authenticity
```

These are API sketches; creating and validating a `TrustedSubtreeStore` requires the reference checkpoint and both consistency proofs described above.

## Differences and security limitations

- The draft defines landmark publication as a deployment-specific protocol; this project only keeps an in-memory sequence and in-memory relying-party configuration.
- The store rejects a new landmark when its configured active limit is reached instead of pruning newest active landmarks.
- Time-bucket boundaries are anchored to Unix epoch multiples, a deterministic prototype choice because the draft does not prescribe the interval origin.
- The prototype's log-entry JSON is not the draft's textual/TLS or X.509 encoding. It does not construct an actual certificate or perform X.509 path validation, subject-key possession, revocation, or validity-time checks.
- Trust depends on correctly provisioned CA/cosigner keys and policy, a sufficiently current reference checkpoint, authenticated delivery of the configuration, and an accurate relying-party clock. In-memory state is lost on restart.
- Landmark-relative verification proves entry inclusion under a previously trusted subtree. It must not be used without that independently authenticated and unexpired trusted subtree. A standalone certificate remains the alternative when the relying party lacks a current landmark.
- The implementation reuses the configured project hash function (SHA-256) and existing signature providers; it adds no cryptographic algorithm.
