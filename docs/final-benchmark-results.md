# Final benchmark configuration and results

## Run identity and environment

The final evaluation run is **`20261218T161225Z-68b22eb8`**. The earlier two-repetition run (`20261218T155859Z-b7d2b401`) remains unchanged and is retained as a pipeline-validation run, not as the basis for strong timing claims.

The final run used 30 measured repetitions after 5 separate warm-ups, tree sizes 100, 1,000, and 10,000, and landmark reuse counts 1, 10, and 100. It wrote 4,260 raw rows and 135 summary groups. There were 3,900 successful and 360 expected-unavailable observations; there were no failed observations. Unavailable values are private-key serialized-size measurements: the provider API does not expose private-key export, and the benchmark intentionally does not serialize private material.

Environment metadata recorded CPython 3.15.0, Windows 11 build 26300, `cryptography` 51.0.1, Streamlit 1.68.0, Pillow 13.0.0, and 16 logical CPUs. The CPU model was unavailable. The workspace has no Git metadata, so no commit hash could be recorded. The exact machine-readable configuration, environment, raw CSV, grouped summary, and charts are preserved in [`data/benchmarks/run-20261218T161225Z-68b22eb8/`](../data/benchmarks/run-20261218T161225Z-68b22eb8/).

## Results at 10,000 leaves

All sizes below are bytes. Timings are median (p95) in microseconds, converted from the raw nanosecond measurements. Payload definitions are deliberately different: the two direct-signature rows are compact message/public-key/signature envelopes; the MTC rows are prototype JSON evidence plus the separately accounted trust configuration described in `benchmarking.md`.

| Approach | Public-key / trust material bytes | Signature bytes in evidence | Complete accounted authentication payload bytes | Sign median (p95), µs | Verify median (p95), µs |
|---|---:|---:|---:|---:|---:|
| ECDSA P-256 direct envelope | 91 | 71 (72) | 386 | 29.2 (31.0) | 80.2 (88.8) |
| ML-DSA-44 direct envelope | 1,334 | 2,420 | 5,166 | 80.8 (215.2) | 48.4 (51.8) |
| Standalone MTC bundle | 1,425 | 4,982 (4,983) | 11,498 | 110.2 (212.2) evidence; 144.8 (276.2) checkpoint | 463.7 (555.0) |
| Landmark-relative evidence | 1,425 | 0 in per-certificate evidence | 8,093 including full one-time trusted setup | not applicable | 267.1 (292.0) cold; 101.5 (109.8) warm |

The standalone row's signature-size metric is aggregate signature material, not one certificate signature. Landmark-relative evidence has no per-certificate signature; its referenced trusted setup contains signatures and is accounted separately. A direct envelope is not a full certificate and is not security-equivalent to a complete MTC bundle.

The public-key figures for the MTC approaches are aggregate CA and witness trust keys. Their equality in this setup reflects the same trust configuration, not that the MTC signatures use the same algorithms as either direct-envelope row.

## Landmark cost and reuse

| Reuse count | Amortized landmark verification median (p95), µs | Amortized accounted payload, bytes |
|---:|---:|---:|
| 1 | 249.6 (276.9) | 8,093.0 |
| 10 | 116.6 (124.1) | 1,875.8 |
| 100 | 102.9 (111.2) | 1,254.1 |

Cold verification includes trusted-subtree setup, evidence parse, and full verification. Warm verification performs evidence parsing and full checking using an already populated trusted store, and measures 101.5 µs median. The amortized figures use the defined model `setup / reuse_count + warm verification`; they are not direct batch-throughput timings. The payload model likewise divides one trusted setup representation over the reuse count and adds each evidence item.

## Merkle scaling

| Tree leaves | Proof size, bytes | Proof generation median (p95), ms | Proof verification median (p95), ms |
|---:|---:|---:|---:|
| 100 | 224 | 0.170 (0.191) | 0.184 (0.211) |
| 1,000 | 320 | 1.856 (2.409) | 1.847 (2.067) |
| 10,000 | 448 | 19.909 (21.169) | 20.898 (22.475) |

The proof path grows in 32-byte sibling hashes and is 448 bytes at 10,000 leaves. The observed proof-generation and proof-verification time rises much faster than the logarithmic proof length because this prototype's recursive tree operations repeatedly hash subtrees. These are implementation timings for this code path, not a theoretical lower bound for Merkle proofs.

### Figures

The benchmark runner produced all figures from raw data. The most relevant source plots are:

**Figure 1.** Key and signature material sizes at 10,000 leaves (bytes).

![Public key sizes](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/public_key_sizes.png)

![Signature sizes](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/signature_sizes.png)

**Figure 2.** Complete accounted authentication payloads for the prototype serialization boundaries (bytes).

![Complete payload sizes](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/complete_payload_sizes.png)

**Figure 3.** Standalone and landmark-relative verification time across tree sizes (nanoseconds; medians).

![Verification time by tree size](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/verification_times_by_tree_size.png)

**Figure 4.** Cold landmark verification includes one-time setup; warm verification reuses trusted state (nanoseconds; medians).

![Landmark cold and warm times](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/landmark_cold_warm_times.png)

**Figure 5.** Defined amortized landmark verification time as setup is reused (nanoseconds; medians).

![Landmark amortized time](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/landmark_amortization_time.png)

**Figure 6.** Inclusion-proof bytes at each measured tree size.

![Inclusion proof sizes](../data/benchmarks/run-20261218T161225Z-68b22eb8/graphs/inclusion_proof_sizes.png)

## Reproduction

Run the same workload configuration from the project root. This intentionally creates a new run directory and does not overwrite prior measurements:

```powershell
python -m mtc_lab.benchmarks.cli --repetitions 30 --warmups 5 --tree-sizes 100,1000,10000 --amortization-counts 1,10,100 --output-root data/benchmarks
```

Run identity and timing values will differ on every replay. The recorded result is regenerated from the original CSV as follows:

```powershell
python -m mtc_lab.benchmarks.cli --graphs-from data/benchmarks/run-20261218T161225Z-68b22eb8/raw_measurements.csv
```

## Methodological limits

Thirty repetitions support more useful medians and p95 estimates than the prior two-repetition pipeline check, but do not establish statistical significance. The nearest-rank p95 is coarse for groups of 30. The measurements come from one Windows host, one Python build, and one cryptography backend; CPU model and Git commit were not available. Scheduling, background load, thermal state, runtime, and backend build affect timing. No confidence intervals, hypothesis tests, or cross-host replication were performed.

Direct ECDSA and ML-DSA envelope verification does not validate X.509 chains, revocation, certificate policies, or name constraints. Complete-payload byte counts are prototype JSON lengths and an explicit accounting model, not DER, TLS, or standardized MTC wire sizes. MTC signatures and trust configuration are not interchangeable with direct-message signatures. Key generation is excluded from timed signing; checkpoint signing and trusted setup are reported separately. See [`benchmarking.md`](benchmarking.md) for all metric boundaries.
