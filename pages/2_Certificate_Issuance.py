import streamlit as st

from mtc_lab.application import get_demo_state, issue_demo_certificate

state = get_demo_state(st.session_state)
st.title("Certificate Issuance")
st.write("Append a certificate-related TBS entry to the in-memory MTC log.")
st.info(
    "This demo creates a log entry containing certificate fields and a subject public-key hash. "
    "It does not issue a complete X.509 certificate. "
    "The temporary subject private key is not retained."
)
with st.form("issue_certificate"):
    common_name = st.text_input("Subject common name", max_chars=200)
    submitted = st.form_submit_button("Append entry and refresh checkpoint")
if submitted:
    try:
        index = issue_demo_certificate(state, common_name)
        st.success(
            f"Entry {index} appended. A current CA-signed and witness-cosigned checkpoint is ready."
        )
    except Exception as exc:
        st.error(f"Entry was not issued: {exc}")
if state.log.get_tree_size():
    st.subheader("Issued log entries")
    st.table(
        [
            {
                "Index": record.index,
                "Serial": record.serial_number,
                "Subject": state.labels.get(record.index, "Unknown"),
            }
            for record in state.log.get_entries_snapshot()
        ]
    )
