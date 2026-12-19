# Experimental evaluation and benchmarks

## Scope

The benchmark suite measures the existing implementation without changing Streamlit session state or the cryptographic, Merkle, evidence, and landmark modules. It compares ECDSA P-256, direct ML-DSA-44, standalone MTC evidence, and landmark-relative evidence. It does not imply full MTC draft or X.509 conformance.

Run from the project root:

```powershell
python -m mtc_lab.benchmarks.cli
```

The default configuration uses 7 timed repetitions, 2 warm-ups, Merkle tree sizes 100/1,000/10,000, and landmark amortization counts 1/10/100. A smaller run suitable for a quick check is:

```powershell
python -m mtc_lab.benchmarks.cli --repetitions 3 --warmups 1 --tree-sizes 16,64 --amortization-counts 1,10
```

Set any of `--repetitions`, `--warmups`, `--tree-sizes`, and `--amortization-counts` to change the experiment. Tree and reuse counts are comma-separated positive integers; tree sizes must be ascending. Use `--output-root` to select a result root. Run IDs are unique by default and existing output directories are never overwritten.

To reproduce a run's configuration while preserving the original results, pass its saved configuration:

```powershell
python -m mtc_lab.benchmarks.cli --config data/benchmarks/run-<run-id>/config.json
```

To regenerate PNG charts from the raw CSV without running cryptographic operations again:

```powershell
python -m mtc_lab.benchmarks.cli --graphs-from data/benchmarks/run-<run-id>/raw_measurements.csv
```

## Output files

Every run is saved to `data/benchmarks/run-<run-id>/`:

- `raw_measurements.csv`: one row per warm-up, timed repetition, static-size observation, or derived amortization estimate. Failures are retained with a status and error field; unavailable private-key serialization is explicitly recorded.
- `summary.json`: grouped successful sample count, failed/unavailable counts, median, and nearest-rank p95 for each metric/tree-size/reuse-count group. Timings use `time.perf_counter_ns()`.
- `environment.json`: UTC run date, Python implementation/version, operating system, CPU information when available, dependency versions, project version, Git commit availability, and configuration.
- `config.json`: machine-readable inputs used by the run.
- `graphs/*.png`: charts generated from the run's samples. The charts show medians, start their vertical axes at zero, and identify units; consult the summary for p95.

## Method and metric boundaries

The fixture uses deterministic, distinct prototype null-entry records, a fixed message, and the same middle-leaf position at each tree size. Cryptographic keys are generated with the existing providers using their normal randomness; key generation and fixture construction are outside timed signing, verification, proof, and setup operations. No private-key serialization is attempted because the provider API intentionally does not expose a safe private-key export. Its size is recorded as unavailable, without serializing or displaying secret material.

All timed operations have configured warm-ups followed by the configured number of samples. Verification actions validate the returned result; a false or raised result is recorded as a failed sample, not discarded. The p95 is the nearest-rank 95th percentile (`ceil(0.95 * n)`). Very small repetition counts make p95 coarse; use the raw rows and sample counts when interpreting them. No statistical significance claim is made.

### Cryptographic operations

- Direct ECDSA P-256 and ML-DSA-44 sign and verify the same fixed challenge through the existing `SignatureProvider` APIs. Signing excludes key generation; verification parses the benchmark JSON envelope, loads its SPKI public key with the existing provider, and verifies the recovered message/signature.
- Standalone MTC evidence signing times the CA and witness signatures over preconstructed zero-timestamp subtree statements. Checkpoint CA/witness signing is reported separately because checkpoints can be reused across multiple evidence bundles. The standalone verification time parses the serialized bundle bytes with `StandaloneBundleVerifier` and requires both `certificate_authenticity` and `transparency` to pass.
- Landmark-relative evidence contains no per-certificate signature. Its signature-byte count is therefore zero for the evidence object; signed checkpoint material in the separately distributed trusted setup is counted independently.

### Authentication payloads

`complete_authentication_payload_bytes` is deliberately split into repeatable prototype-serialization boundaries:

- Direct signature envelope: compact JSON containing algorithm label, fixed message, DER SubjectPublicKeyInfo, and signature. It excludes an X.509 certificate, issuer chain, revocation data, and trust-store distribution.
- Standalone MTC: actual `StandaloneMTCBundle.to_bytes()` JSON, including entry, inclusion proof, subtree and consistency proofs, CA/witness subtree signatures, and checkpoint signatures, plus a separate compact trust-anchor representation containing the trusted CA/witness identities, algorithms, and public keys. Trust anchors are configured independently and are not inserted into the untrusted bundle itself.
- Landmark-relative MTC: actual `LandmarkRelativeEvidence.to_bytes()` JSON plus a compact trusted-setup representation containing landmark metadata, two trusted subtree hashes and consistency paths, signed reference checkpoint, and a separate CA/witness trust-anchor representation. The setup bytes are normally provisioned once and cached; amortized payload reports divide that setup cost by the reuse count and add each evidence object.

All JSON lengths describe this repository's educational formats, not TLS, DER, X.509, or official IETF MTC wire sizes. The direct signature envelopes and MTC evidence are not interchangeable security protocols; exclusions are listed so a signature alone is not compared with a complete evidence bundle.

### Merkle and landmark measurements

- Inclusion proof size is the number of 32-byte sibling hashes only. It excludes the leaf, root, and serialization metadata. Proof generation calls `MerkleTree.inclusion_proof`; proof verification calls the existing Merkle verifier against the measured tree root.
- Landmark allocation times only `LandmarkAllocator.allocate`. Distribution preparation separately measures subtree derivation and consistency-proof creation. Trusted-subtree setup measures `TrustedSubtreeStore.add_verified_landmark`, including checkpoint authentication and both consistency-proof checks.
- Cold landmark verification times setup into an empty store followed by evidence JSON parsing and a full `LandmarkRelativeVerifier.verify` call. Warm verification uses an already authenticated store but still parses the evidence and runs the same complete evidence, trust lookup, expiration, and inclusion checks. Only trusted-subtree setup is omitted from warm timing.
- Amortized time samples pair setup and warm samples and calculate `setup sample / reuse count + warm sample`. Amortized bytes are `trusted setup bytes / reuse count + landmark-relative evidence bytes`. These are explicit cost models, not elapsed batch measurements.

## Graphs

Each run generates charts for public-key and signature bytes, complete authentication payload size, signing and verification times, inclusion-proof size, proof generation/verification time by tree size, landmark allocation and trusted-subtree setup cost, cold versus warm landmark verification, and amortized landmark verification time and payload. The charts are derived from raw samples by `mtc_lab.benchmarks.plots`; no result values are entered manually.

## Limitations

- A single host, Python runtime, crypto backend, and run do not establish universal performance or statistical significance. CPU scheduling, thermal state, backend build options, and environment load can affect results.
- The issuance log uses an immutable tuple snapshot and appends by copying it; fixture construction is outside the proof and signing timers, but it can make the largest default fixture slower to prepare.
- Direct signature payloads are simplified envelopes, not ordinary certificate-chain validation. MTC verification relies on a demo CA and one witness; their trust keys are included as a separately measured trust configuration, not bootstrapped from the bundle.
- The standalone and landmark evidence formats are prototype JSON, and the landmark trusted-setup format is a benchmark accounting representation. They are not standardized transfer encodings.
- Checkpoint signing is reported as a distinct operation; the per-evidence signing metric excludes it because checkpoint signatures may be reused. Landmark-relative warm verification assumes the trusted setup was previously delivered and accepted.
- Private-key serialized size is unavailable through the provider interface and is intentionally not measured. Key generation is excluded from signing/verification timing.
- Benchmarking requires ML-DSA-44 support in the installed `cryptography` backend and Pillow for PNG output. Setup failures are recorded in the raw results; no fallback algorithm is substituted.
