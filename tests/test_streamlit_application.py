"""Application-facing integration tests for the Streamlit MTC Lab."""

import time
from dataclasses import replace
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from mtc_lab.application import (
    allocate_landmark,
    create_bundle,
    create_demo_state,
    issue_demo_certificate,
    make_landmark_evidence,
    verify_landmark_evidence,
    verify_standalone,
)
from mtc_lab.ca import log_origin_for
from mtc_lab.client import LandmarkRelativeEvidence, StandaloneMTCBundle


def test_streamlit_entrypoint_and_all_registered_pages_import():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    assert not app.exception
    assert any("MTC Lab" in title.value for title in app.title)

    page_paths = (
        "pages/1_Dashboard.py",
        "pages/2_Certificate_Issuance.py",
        "pages/3_Merkle_Tree.py",
        "pages/4_Certificate_Verification.py",
        "pages/5_Performance_Benchmarks.py",
        "pages/6_Landmark_Management.py",
    )
    for path in page_paths:
        app.switch_page(path).run()
        assert not app.exception, path


def test_certificate_issuance_through_application_page():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    app.switch_page("pages/2_Certificate_Issuance.py").run()
    app.text_input[0].set_value("app.example")
    app.form_submit_button[0].click().run()
    assert not app.exception
    assert app.session_state["mtc_lab_state"].log.get_tree_size() == 1
    assert any("Entry 0 appended" in item.value for item in app.success)


def test_merkle_visualization_tracks_new_entries_and_selected_leaf():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    app.switch_page("pages/2_Certificate_Issuance.py").run()
    for name in ("first.example", "second.example", "third.example"):
        app.text_input[0].set_value(name)
        app.form_submit_button[0].click().run()
    app.switch_page("pages/3_Merkle_Tree.py").run()
    assert not app.exception
    assert any("Sibling hashes" in item.value for item in app.markdown)
    assert any("selected inclusion proof reaches" in item.value for item in app.success)
    app.selectbox[0].select(2).run()
    assert not app.exception
    assert app.session_state["mtc_lab_state"].log.get_tree_size() == 3


def test_standalone_bundle_upload_and_verification_through_ui():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    app.switch_page("pages/2_Certificate_Issuance.py").run()
    app.text_input[0].set_value("ui.example")
    app.form_submit_button[0].click().run()
    app.switch_page("pages/4_Certificate_Verification.py").run()
    app.button(key="create_bundle").click().run()
    encoded = app.session_state["bundle_display"]
    app.file_uploader(key="standalone_upload").upload("bundle.json", encoded).run()
    app.button(key="verify_bundle").click().run()
    assert not app.exception
    assert any("All checks passed" in item.value for item in app.success)


def test_landmark_allocation_and_relative_upload_through_ui():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    app.switch_page("pages/2_Certificate_Issuance.py").run()
    app.text_input[0].set_value("landmark-ui.example")
    app.form_submit_button[0].click().run()
    app.switch_page("pages/6_Landmark_Management.py").run()
    app.button(key="allocate_landmark").click().run()
    assert (
        len(
            app.session_state["mtc_lab_state"].trusted_subtrees.list_active(
                app.session_state["mtc_lab_state"].ca_cosigner.ca_id,
                now=int(time.time()),
            )
        )
        == 2
    )
    app.button(key="create_landmark_evidence").click().run()
    encoded = app.session_state["landmark_evidence"]
    app.switch_page("pages/4_Certificate_Verification.py").run()
    app.file_uploader(key="landmark_upload").upload("landmark.json", encoded).run()
    app.button(key="verify_landmark_evidence").click().run()
    assert not app.exception
    assert any("locally trusted active landmark" in item.value for item in app.success)


def test_malformed_upload_is_rejected_by_ui_without_crashing():
    app = AppTest.from_file(Path(__file__).parents[1] / "app.py", default_timeout=20).run()
    app.switch_page("pages/4_Certificate_Verification.py").run()
    app.file_uploader(key="standalone_upload").upload("bad.json", b"not json").run()
    app.button(key="verify_bundle").click().run()
    assert not app.exception
    assert app.error


def test_standalone_bundle_round_trip_and_fail_closed_tampering():
    state = create_demo_state()
    index = issue_demo_certificate(state, "bundle.example")
    encoded = create_bundle(state, index)
    report = verify_standalone(state, encoded)
    assert report.certificate_authenticity
    assert report.transparency
    assert report.checkpoint_authenticity

    bundle = StandaloneMTCBundle.from_bytes(encoded)
    bad_signature = replace(bundle.subtree_cosignatures[0], signature=b"\x00" * 64)
    damaged = replace(
        bundle,
        subtree_cosignatures=(bad_signature, *bundle.subtree_cosignatures[1:]),
    )
    with pytest.raises(ValueError):
        verify_standalone(state, damaged.to_bytes())
    bad_proof = replace(bundle.inclusion_proof, inclusion_path=(b"\x00" * 32,))
    damaged_proof = replace(bundle, inclusion_proof=bad_proof)
    with pytest.raises(ValueError):
        verify_standalone(state, damaged_proof.to_bytes())
    with pytest.raises(ValueError):
        verify_standalone(state, b"not JSON")


def test_landmark_allocation_trusted_subtrees_and_evidence_round_trip():
    state = create_demo_state()
    index = issue_demo_certificate(state, "landmark.example")
    landmark = allocate_landmark(state, now=1_900_000_000)
    assert landmark is not None
    trusted = state.trusted_subtrees.list_active(state.ca_cosigner.ca_id, now=1_900_000_000)
    assert len(trusted) == 2
    assert {item.landmark_number for item in trusted} == {landmark.number}

    evidence = make_landmark_evidence(state, index)
    parsed = LandmarkRelativeEvidence.from_bytes(evidence.to_bytes())
    report = verify_landmark_evidence(state, parsed, now=1_900_000_000)
    assert report.entry_integrity and report.merkle_inclusion
    assert report.trusted_subtree.landmark_number == landmark.number

    with pytest.raises(ValueError):
        LandmarkRelativeEvidence.from_bytes(b"{malformed")
    with pytest.raises(ValueError):
        verify_landmark_evidence(state, parsed, now=1_900_000_000 + 400 * 24 * 60 * 60)


def test_landmark_relative_evidence_cannot_add_trust():
    state = create_demo_state()
    index = issue_demo_certificate(state, "untrusted.example")
    allocate_landmark(state, now=1_900_000_000)
    evidence = make_landmark_evidence(state, index)
    altered = replace(
        evidence,
        ca_id="55555.9",
        log_origin=log_origin_for("55555.9", evidence.log_number),
    )
    with pytest.raises(ValueError):
        verify_landmark_evidence(state, altered, now=1_900_000_000)
