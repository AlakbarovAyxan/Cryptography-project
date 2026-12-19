"""MTC Lab Streamlit entry point."""

import streamlit as st

from mtc_lab.application import get_demo_state

st.set_page_config(page_title="MTC Lab", page_icon="🌳", layout="wide")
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
st.sidebar.title("MTC Lab")
st.sidebar.caption("Educational Merkle Tree Certificate prototype")
st.sidebar.caption(f"In-memory log: {state.log.get_tree_size()} entries")
page.run()
