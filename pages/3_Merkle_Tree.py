import streamlit as st

from mtc_lab.application import get_demo_state

state = get_demo_state(st.session_state)
st.title("Merkle Tree and Inclusion Proofs")
st.write("Inspect the current append-only log root and the proof path for a selected entry.")
snapshot = state.log.get_snapshot()
st.metric("Tree size", snapshot.tree_size)
st.code(snapshot.root_hash.hex(), language=None)
if snapshot.tree_size:
    index = st.selectbox(
        "Entry index",
        range(snapshot.tree_size),
        format_func=lambda i: f"{i}: {state.labels.get(i, 'Entry')}",
    )
    proof = state.log.get_inclusion_proof(index)
    st.write(f"**Proof index:** {proof.leaf_index}")
    st.write(f"**Sibling hashes:** {len(proof.inclusion_path)}")
    st.table(
        [
            {"Level": level, "Sibling hash": node.hex()}
            for level, node in enumerate(proof.inclusion_path)
        ]
    )
    st.caption(
        "The proof demonstrates log inclusion against a root. "
        "Inclusion alone is not certificate authenticity or transparency."
    )
else:
    st.info("Issue a certificate-related entry before inspecting a proof.")
