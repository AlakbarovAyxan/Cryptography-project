import streamlit as st

from mtc_lab.application import get_demo_state

state = get_demo_state(st.session_state)
st.title("MTC Lab — Dashboard")
st.write(
    "Explore how certificate-related entries can be logged, authenticated with "
    "Merkle proofs, and checked against signed checkpoints."
)
st.warning(
    "Educational prototype only. This app does not create X.509 certificates, "
    "perform browser trust validation, or provide production CA services."
)
snapshot = state.log.get_snapshot()
first, second, third = st.columns(3)
first.metric("Logged entries", snapshot.tree_size)
second.metric("Log number", state.log.log_number)
third.metric("Witness quorum", "1 required")
st.subheader("Current log status")
st.write("**CA identifier:** `" + state.ca_cosigner.cosigner_name.decode("ascii") + "`")
st.write(
    "**Log origin:** `" + state.checkpoint.log_origin.decode("ascii") + "`"
    if state.checkpoint
    else "**Log origin:** ready; no checkpoint yet"
)
st.write("**Tree root:** `" + snapshot.root_hash.hex() + "`")
st.write(
    "**Checkpoint:** "
    + (
        f"tree size {state.checkpoint.tree_size}, signed by the demo CA and witness"
        if state.checkpoint
        else "not yet issued"
    )
)
st.caption("All log and trust configuration data is held in memory for this browser session.")
