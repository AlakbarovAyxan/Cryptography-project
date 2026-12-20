"""Research overview for the current in-memory MTC Lab session."""

import streamlit as st

from mtc_lab.application import get_demo_state

state = get_demo_state(st.session_state)
snapshot = state.log.get_snapshot()
st.title("MTC Lab", icon=":material/security:")
st.caption(
    "Explore certificate-related log entries, Merkle inclusion proofs, and "
    "authenticated checkpoints in a local research prototype."
)
st.warning(
    "Educational prototype only. MTC Lab does not create X.509 certificates, "
    "perform browser trust validation, or provide production CA services.",
    icon=":material/science:",
)

with st.container(horizontal=True):
    st.metric("Logged entries", snapshot.tree_size, border=True)
    st.metric("Merkle tree size", snapshot.tree_size, border=True)
    st.metric(
        "Checkpoint status",
        "Signed" if state.checkpoint else "Not issued",
        border=True,
        help="A checkpoint is a signed snapshot of the log at a particular tree size.",
    )
    st.metric(
        "Witness quorum",
        "1 required",
        border=True,
        help="The demo policy requires one configured witness cosignature.",
    )

st.subheader("Current log", icon=":material/account_tree:")
log_info, root_info = st.columns([1, 1.2], gap="large")
with log_info:
    st.write("**CA identifier**", f"`{state.ca_cosigner.cosigner_name.decode('ascii')}`")
    st.write("**Log number**", state.log.log_number)
    st.write(
        "**Log origin**",
        f"`{state.checkpoint.log_origin.decode('ascii')}`"
        if state.checkpoint
        else "Ready; no checkpoint yet",
    )
    st.write(
        "**Checkpoint**",
        f"Tree size {state.checkpoint.tree_size}; signed by the demo CA and witness"
        if state.checkpoint
        else "Not yet issued",
    )
with root_info:
    root_hash = snapshot.root_hash.hex()
    short_root = f"{root_hash[:20]}…{root_hash[-12:]}"
    st.write("**Current root hash**")
    st.code(short_root, language=None)
    with st.expander("View and copy the full root hash"):
        st.code(root_hash, language=None)
        st.caption(
            "The root is a digest of the current log. A root hash alone is not an "
            "authenticated checkpoint or a trust anchor."
        )

st.subheader("Research workflow", icon=":material/route:")
workflow = st.columns(4, gap="large")
for column, icon, title, description in zip(
    workflow,
    ("upload_file", "account_tree", "draw", "verified_user"),
    ("1 · Issue", "2 · Log", "3 · Authenticate", "4 · Verify"),
    (
        "Add a certificate-related record to this session's log.",
        "Place its digest in the append-only Merkle tree.",
        "Use the demo CA and witness to authenticate checkpoint evidence.",
        "Check inclusion and evidence against the configured trust policy.",
    ),
    strict=True,
):
    with column:
        st.markdown(f":material/{icon}:")
        st.markdown(f"**{title}**")
        st.caption(description)

with st.expander("How to use this application"):
    st.markdown(
        "1. **Certificate Issuance:** enter a subject name to append a record.\n"
        "2. **Merkle Tree:** choose the record and inspect its proof path to the root.\n"
        "3. **Landmarks:** allocate trusted subtrees for a populated log.\n"
        "4. **Certificate Verification:** create or upload evidence and review the checks.\n"
        "5. **Performance Benchmarks:** compare measurements from saved benchmark runs."
    )
    st.caption(
        "All log entries and trust configuration are held in memory for this browser "
        "session. Refreshing or restarting resets the demo state."
    )
