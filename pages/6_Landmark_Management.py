"""Inspect immutable landmarks and locally authenticated subtree configuration."""

import pandas as pd
import streamlit as st

from mtc_lab.application import (
    allocate_landmark,
    get_demo_state,
    make_landmark_evidence,
    verify_landmark_evidence,
)

state = get_demo_state(st.session_state)
now = int(pd.Timestamp.now(tz="UTC").timestamp())
st.title("Landmark management", icon=":material/location_on:")
st.caption(
    "Landmarks name append-only log sizes. Their subtree hashes become trusted "
    "only after checkpoint and consistency verification. A returning client can reuse "
    "that trusted subtree information."
)
st.warning(
    "Uploaded evidence cannot add or replace trusted subtrees. "
    "Trust configuration is local to this in-memory session."
)
with st.container(border=True):
    st.subheader("Allocate a landmark")
    st.caption("Save authenticated subtree information for the current log size.")
    allocate = st.button(
        "Allocate at current tree size",
        key="allocate_landmark",
        type="primary",
        icon=":material/bookmark_add:",
    )
if allocate:
    try:
        landmark = allocate_landmark(state, now=now)
        if landmark is None:
            st.info(
                "No landmark was allocated: the tree has not grown since the "
                "previous landmark, or this time interval was already used."
            )
        else:
            st.success(
                f"Landmark {landmark.number} allocated at tree size "
                f"{landmark.tree_size}; both subtrees were authenticated and "
                "stored as trusted configuration."
            )
    except Exception as exc:
        st.error(f"Landmark allocation failed: {exc}")

st.subheader("Configured landmark sequence")
landmark_rows = [
    {
        "Number": item.number,
        "Tree size": item.tree_size,
        "Expiration (UTC)": pd.to_datetime(item.expiration_time, unit="s", utc=True)
        if item.expiration_time
        else "—",
        "Status": (
            "Initial marker"
            if item.number == 0
            else "Active"
            if item.expiration_time > now
            else "Expired / inactive"
        ),
    }
    for item in state.sequence.landmarks
]
if landmark_rows:
    active_count = sum(
        item.number > 0 and item.expiration_time > now for item in state.sequence.landmarks
    )
    expired_count = sum(
        item.number > 0 and item.expiration_time <= now for item in state.sequence.landmarks
    )
    st.badge(
        f"{active_count} active",
        icon=":material/check_circle:" if active_count else ":material/pending:",
        color="green" if active_count else "gray",
    )
    if expired_count:
        st.badge(
            f"{expired_count} expired or inactive",
            icon=":material/history:",
            color="orange",
        )
    if state.sequence.landmarks[0].number == 0:
        st.badge("Initial log marker", icon=":material/flag:", color="blue")
    st.dataframe(
        landmark_rows,
        hide_index=True,
        width="stretch",
        alt="Landmark sequence with tree sizes, expiry times, and activity status",
    )
else:
    st.info("No landmarks have been allocated in this session yet.")
st.subheader("Trusted subtrees")
trusted = state.trusted_subtrees.list_active(state.ca_cosigner.ca_id, now=now)
if trusted:
    st.caption(f"{len(trusted)} active trusted subtree(s) under the local demo policy.")
    st.dataframe(
        [
            {
                "Landmark": item.landmark_number,
                "Interval": f"[{item.start}, {item.end})",
                "Subtree hash": f"{item.subtree_hash.hex()[:18]}…{item.subtree_hash.hex()[-8:]}",
                "Expiration (UTC)": pd.to_datetime(item.expiration_time, unit="s", utc=True),
                "Trust policy": item.trust_policy_name,
            }
            for item in trusted
        ],
        hide_index=True,
        width="stretch",
        alt="Active trusted subtrees, their intervals, expiry times, and trust policies",
    )
    with st.expander("View and copy full trusted subtree hashes"):
        st.dataframe(
            [
                {
                    "Landmark": item.landmark_number,
                    "Interval": f"[{item.start}, {item.end})",
                    "Full subtree hash": item.subtree_hash.hex(),
                }
                for item in trusted
            ],
            hide_index=True,
            width="stretch",
            alt="Full hashes for each locally trusted subtree",
        )
else:
    st.info("No trusted subtrees yet. Allocate a landmark from a populated log.")

if state.log.get_tree_size():
    st.subheader("Create landmark-relative evidence")
    idx = st.selectbox(
        "Entry",
        range(state.log.get_tree_size()),
        key="landmark_entry",
        format_func=lambda i: f"{i}: {state.labels.get(i, 'Entry')}",
    )
    if st.button(
        "Create evidence for selected entry",
        key="create_landmark_evidence",
        type="primary",
        icon=":material/package_2:",
    ):
        try:
            evidence = make_landmark_evidence(state, idx)
            st.session_state["landmark_evidence"] = evidence.to_bytes()
            st.success(
                f"Evidence for entry {idx} created against landmark {evidence.landmark_number}."
            )
        except Exception as exc:
            st.error(f"Evidence could not be created: {exc}")
    encoded = st.session_state.get("landmark_evidence")
    if encoded:
        st.download_button(
            "Download landmark-relative evidence",
            encoded,
            "mtc-landmark-evidence.json",
            "application/json",
        )
        if st.button("Verify generated evidence locally", key="verify_generated_landmark"):
            try:
                from mtc_lab.client import LandmarkRelativeEvidence

                report = verify_landmark_evidence(
                    state, LandmarkRelativeEvidence.from_bytes(encoded)
                )
                st.success(
                    f"Verified using landmark {report.trusted_subtree.landmark_number}, "
                    f"interval [{report.trusted_subtree.start}, "
                    f"{report.trusted_subtree.end})."
                )
            except Exception as exc:
                st.error(f"Local verification failed: {exc}")
