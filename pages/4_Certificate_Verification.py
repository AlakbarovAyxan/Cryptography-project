import hashlib

import streamlit as st

from mtc_lab.application import (
    MAX_UPLOAD_BYTES,
    create_bundle,
    decode_standalone,
    get_demo_state,
    verify_landmark_evidence,
    verify_standalone,
)
from mtc_lab.client import LandmarkRelativeEvidence

state = get_demo_state(st.session_state)
st.title("Certificate Evidence Verification")
st.caption(
    "Standalone evidence checks signed checkpoints; landmark-relative evidence "
    "uses local trusted subtree configuration."
)
tab_bundle, tab_landmark = st.tabs(["Standalone bundle", "Landmark-relative evidence"])

with tab_bundle:
    st.subheader("Create standalone bundle")
    if not state.log.get_tree_size():
        st.info("Issue an entry before creating evidence.")
    else:
        idx = st.selectbox(
            "Entry to package",
            range(state.log.get_tree_size()),
            key="bundle_entry",
            format_func=lambda i: f"{i}: {state.labels.get(i, 'Entry')}",
        )
        if st.button("Create standalone evidence", key="create_bundle"):
            try:
                encoded = create_bundle(state, idx)
                st.session_state["bundle_display"] = encoded
                st.success(
                    "Evidence bundle created. This is a prototype JSON container, "
                    "not an X.509 certificate."
                )
            except Exception as exc:
                st.error(f"Bundle creation failed: {exc}")
        encoded = st.session_state.get("bundle_display")
        if encoded:
            st.download_button(
                "Download bundle", encoded, file_name="mtc-evidence.json", mime="application/json"
            )
            with st.expander("Inspect generated bundle"):
                st.code(encoded.decode("ascii"), language="json")
    upload = st.file_uploader(
        "Upload standalone evidence JSON (maximum 8 MiB)",
        type=["json"],
        max_upload_size=8,
        key="standalone_upload",
    )
    if upload is not None:
        data = upload.getvalue()
        upload_digest = hashlib.sha256(data).hexdigest()
        if len(data) > MAX_UPLOAD_BYTES:
            st.error("Upload rejected: the 8 MiB limit was exceeded.")
        else:
            if st.button("Verify standalone bundle", key="verify_bundle"):
                try:
                    bundle = decode_standalone(data)
                    result = verify_standalone(state, data)
                    checks = {
                        "Valid bundle structure and entry": result.entry_integrity,
                        "Merkle inclusion proof": result.merkle_inclusion,
                        "CA subtree signature": result.ca_authenticity,
                        "Checkpoint authenticity": result.checkpoint_authenticity,
                        "Configured witness signature valid": (
                            state.witness.cosigner_name in result.authenticated_subtree_cosigners
                        ),
                        "Witness signature quorum": result.witness_quorum,
                        "Subtree to checkpoint consistency": result.subtree_checkpoint_consistency,
                        "Checkpoint continuity or valid initial checkpoint": (
                            result.checkpoint_consistency or bundle.previous_checkpoint is None
                        ),
                    }
                    st.session_state["bundle_result"] = checks
                    st.session_state["bundle_result_digest"] = upload_digest
                    st.session_state.pop("bundle_error", None)
                except Exception as exc:
                    st.session_state["bundle_result"] = {"Bundle accepted": False}
                    st.session_state["bundle_error"] = str(exc)
                    st.session_state["bundle_result_digest"] = upload_digest
            checks = (
                st.session_state.get("bundle_result")
                if st.session_state.get("bundle_result_digest") == upload_digest
                else None
            )
            if checks:
                for label, passed in checks.items():
                    (st.success if passed else st.error)(
                        f"{'PASS' if passed else 'FAIL'} — {label}"
                    )
                if (
                    st.session_state.get("bundle_error")
                    and st.session_state.get("bundle_result_digest") == upload_digest
                ):
                    st.caption(
                        "Verification rejected the evidence: "
                        f"{st.session_state.pop('bundle_error')}"
                    )
                if not all(checks.values()):
                    st.error(
                        "Evidence is not fully trusted. Inclusion by itself is not "
                        "a successful verification result."
                    )
                else:
                    st.success("All checks passed under the demo CA and witness trust policy.")

with tab_landmark:
    st.subheader("Upload landmark-relative evidence")
    upload_lr = st.file_uploader(
        "Upload landmark-relative JSON (maximum 8 MiB)",
        type=["json"],
        max_upload_size=8,
        key="landmark_upload",
    )
    if upload_lr is not None:
        data = upload_lr.getvalue()
        if len(data) > MAX_UPLOAD_BYTES:
            st.error("Upload rejected: the 8 MiB limit was exceeded.")
        elif st.button("Verify landmark-relative evidence", key="verify_landmark_evidence"):
            try:
                evidence = LandmarkRelativeEvidence.from_bytes(data)
                report = verify_landmark_evidence(state, evidence)
                st.success("Evidence is included in a locally trusted active landmark subtree.")
                st.write(f"**Trusted CA/log:** {evidence.ca_id} / {evidence.log_number}")
                st.write(
                    f"**Landmark:** {report.trusted_subtree.landmark_number}, "
                    f"tree size {report.trusted_subtree.landmark_tree_size}"
                )
                st.write(
                    f"**Trusted interval:** [{report.trusted_subtree.start}, "
                    f"{report.trusted_subtree.end})"
                )
                st.write("**Merkle inclusion:** PASS")
                st.write("**Entry integrity:** PASS")
            except Exception as exc:
                st.error(
                    f"Evidence rejected; no uploaded hash is used as a trust anchor. Reason: {exc}"
                )
