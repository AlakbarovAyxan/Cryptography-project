# Streamlit application

## Scope and draft

The interface connects the existing Milestones 1–7 modules to a small educational workflow. It uses `draft-ietf-plants-merkle-tree-certs-09`, the latest revision listed by the IETF Datatracker when this milestone was implemented (latest revision dated 2026-12-02; record updated 2026-12-11). The draft remains a work in progress. See the [current Datatracker record](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/).

The application is a prototype. Its log entry codec and standalone evidence JSON are project formats, not the draft's TLS/DER/X.509 encodings. It does not construct an X.509 certificate, perform certificate-chain or revocation checking, or integrate with browser trust stores.

## Start the application

Activate the project's `.venv`, then run from the project root:

```powershell
streamlit run app.py
```

If the `streamlit` command is not on PowerShell's PATH, use the environment's executable:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Pages

- **Dashboard:** current in-memory log size, root hash, checkpoint, and prototype warnings.
- **Certificate Issuance:** appends a certificate-related TBS entry and refreshes the CA and witness checkpoint. It does not issue a complete certificate.
- **Merkle Tree:** displays the root and an entry's inclusion path.
- **Certificate Verification:** creates/downloads standalone bundles and independently checks uploaded bundles; also accepts landmark-relative evidence uploads.
- **Landmarks:** displays append-only landmarks and trusted subtrees, allocates a landmark from the existing allocator, and creates/downloads landmark-relative evidence.
- **Performance Benchmarks:** intentionally remains unimplemented in this milestone.

## Example workflow

1. Open **Certificate Issuance**, enter a common name, and append an entry. The app creates an ephemeral ML-DSA-44 subject key pair for the key hash; its private key is not retained in the session state. The entry is a TBS log entry, not an X.509 certificate.
2. Visit **Merkle Tree** to inspect the root and the selected entry's proof path. A proof only establishes inclusion against a root; it does not authenticate the CA or checkpoint.
3. In **Certificate Verification**, create a standalone bundle for the entry and download the JSON evidence. The independent verifier checks the bundle shape, entry integrity, inclusion, CA subtree signature, signed checkpoint, witness quorum, and subtree-to-checkpoint consistency as separate conditions.
4. Open **Landmarks** and allocate a landmark for the current log. The application stores the two associated subtrees only after validating their consistency against the signed and witnessed checkpoint.
5. Create and download landmark-relative evidence for an entry covered by the landmark. The same page can verify the generated evidence; the verification page can also verify an uploaded evidence file against the session's local trusted subtree store.

Standalone bundles and landmark-relative evidence are limited to 8 MiB. Uploaded fields identify a CA, log, landmark, and proof; an uploaded subtree hash is never accepted as a trust anchor. The trusted configuration comes only from the in-memory store populated through verified landmark allocation.

## Existing module integration

`mtc_lab.application` is the Streamlit-facing orchestration layer. It uses `AppendOnlyIssuanceLog`, `CACosigner`, `WitnessCosigner`, the crypto provider interfaces, `LandmarkAllocator`, `derive_landmark_subtrees`, `TrustedSubtreeStore`, `StandaloneBundleVerifier`, and `LandmarkRelativeVerifier`. Pages render inputs and reports; they do not implement hash or signature algorithms. Landmark-relative JSON serialization is provided by `LandmarkRelativeEvidence.to_bytes()` and `.from_bytes()` and carries evidence only, not trust configuration.

The default demonstration policy trusts a session-local ML-DSA-44 CA key and an ECDSA P-256 witness key, and requires one witness. These are generated in memory for the demo and are not persisted or exportable through the UI. They are not managed production keys or an independently provisioned trust root.

## Restart and limitations

Log entries, labels, checkpoints, signing handles, landmarks, and trusted subtrees live only in Streamlit session state. They are lost when that session ends or the app process restarts. A bundle downloaded before restart remains a file, but the new session generates different trust keys and therefore will not trust a bundle from the previous session.

This application is not a production CA, not a browser trust implementation, and not a claim of full IETF draft compliance. It omits X.509 issuance and path validation, subject proof of possession, revocation, network witness services, durable audit storage, and production key custody. Error messages are for learning and should not be used as an operational security signal.
