"""MTC Lab Streamlit entry point."""

import streamlit as st

from mtc_lab.application import get_demo_state

st.set_page_config(
    page_title="MTC Lab",
    page_icon="🔐",
    layout="wide",
)
state = get_demo_state(st.session_state)

page = st.navigation(
    {
        "": [
            st.Page("pages/1_Dashboard.py", title="Dashboard", icon=":material/dashboard:"),
            st.Page(
                "pages/2_Certificate_Issuance.py",
                title="Certificate Issuance",
                icon=":material/add_circle:",
            ),
            st.Page("pages/3_Merkle_Tree.py", title="Merkle Tree", icon=":material/account_tree:"),
            st.Page(
                "pages/4_Certificate_Verification.py",
                title="Certificate Verification",
                icon=":material/verified_user:",
            ),
            st.Page(
                "pages/6_Landmark_Management.py",
                title="Landmarks",
                icon=":material/location_on:",
            ),
            st.Page(
                "pages/5_Performance_Benchmarks.py",
                title="Performance Benchmarks",
                icon=":material/monitoring:",
            ),
        ]
    },
    position="sidebar",
)
st.sidebar.title("MTC Lab", icon=":material/security:")
st.sidebar.caption("Cryptography research workspace")
st.sidebar.badge("Educational prototype", color="blue")
st.sidebar.metric("Session log entries", state.log.get_tree_size())
st.sidebar.caption("Log and trust state stay in this browser session.")
page.run()
