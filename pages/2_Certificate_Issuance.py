import streamlit as st

from mtc_lab.application import get_demo_state, issue_demo_certificate

state = get_demo_state(st.session_state)
st.title("Certificate issuance", icon=":material/post_add:")
st.caption("Add a certificate-related log record and refresh the signed checkpoint.")
st.info(
    "This demo creates a log entry containing certificate fields and a subject public-key hash. "
    "It does not issue a complete X.509 certificate. "
    "The temporary subject private key is not retained."
)
with st.container(border=True):
    st.subheader("Create a log record")
    st.caption(
        "The subject common name labels this demo record. It is not a registered domain "
        "check and does not create a browser certificate."
    )
    with st.form("issue_certificate"):
        common_name = st.text_input(
            "Subject common name",
            max_chars=200,
            placeholder="training.example",
            help="Enter a short label for the certificate-related log entry.",
        )
        submitted = st.form_submit_button(
            "Append record and refresh checkpoint",
            type="primary",
            icon=":material/add_circle:",
        )
if submitted:
    try:
        index = issue_demo_certificate(state, common_name)
        st.session_state["last_issued_index"] = index
        st.toast(f"Record {index} was appended and checkpointed.", icon=":material/check_circle:")
    except Exception as exc:
        st.error(f"Entry was not issued: {exc}")
last_issued_index = st.session_state.get("last_issued_index")
if last_issued_index is not None and last_issued_index < state.log.get_tree_size():
    record = state.log.get_entry(last_issued_index)
    st.success(
        f"Entry {record.index} appended. A current CA-signed and witness-cosigned "
        "checkpoint is ready."
    )
    with st.container(border=True):
        st.subheader("Latest record")
        detail_columns = st.columns(3)
        detail_columns[0].metric("Entry index", record.index)
        detail_columns[1].metric("Serial number", str(record.serial_number))
        detail_columns[2].metric("Subject", state.labels.get(record.index, "Unknown"))
if state.log.get_tree_size():
    st.subheader("Log records")
    records = state.log.get_entries_snapshot()
    st.dataframe(
        [
            {
                "Index": record.index,
                "Serial": record.serial_number,
                "Subject": state.labels.get(record.index, "Unknown"),
            }
            for record in records
        ],
        hide_index=True,
        width="stretch",
        alt="Certificate-related records currently appended to the session log",
    )
