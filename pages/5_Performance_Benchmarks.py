"""Interactive views over completed benchmark artifacts; this page never runs benchmarks."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from mtc_lab.benchmarks.chart_style import APPROACH_COLORS, polish_figure
from mtc_lab.benchmarks.dashboard import discover_benchmark_runs, summary_rows

st.title("Performance Benchmarks")
st.caption("Explore saved measurements. Opening this page never starts a benchmark run.")
root = Path(__file__).resolve().parents[1] / "data" / "benchmarks"
runs, artifact_errors = discover_benchmark_runs(root)
if artifact_errors:
    with st.expander(f"Incomplete or invalid run folders ({len(artifact_errors)})"):
        for error in artifact_errors:
            st.warning(error)
if not runs:
    st.error("No valid saved benchmark runs were found. Add a completed run under data/benchmarks.")
    st.stop()

run_ids = [run["run_id"] for run in runs]
run_column, config_column = st.columns([1, 2], gap="large")
with run_column:
    selected_id = st.selectbox(
        "Benchmark run",
        run_ids,
        index=0,
        help="Newest completed valid run is selected by default.",
    )
run = next(item for item in runs if item["run_id"] == selected_id)
config = run["config"]
environment = run["environment"]
with config_column:
    st.caption(
        f"Run {run['run_id']} · {config.get('repetitions', '—')} repetitions · "
        f"{config.get('warmups', '—')} warm-ups · tree sizes "
        f"{', '.join(map(str, config.get('tree_sizes', [])))} · reuse counts "
        f"{', '.join(map(str, config.get('amortization_counts', [])))}"
    )

summary = run["summary"]
tree_sizes = sorted({int(row["tree_size"]) for row in summary if row.get("tree_size") is not None})
payload_reuses = sorted(
    {
        int(row["amortization_count"])
        for row in summary
        if row.get("metric") == "amortized_authentication_payload_bytes"
        and row.get("amortization_count") is not None
    }
)
st.subheader("Total authentication payload")
st.caption(
    "Payload uses the runner's complete-authentication accounting. Landmark-relative bars "
    "include the selected share of saved setup/distribution payload; other approaches use "
    "their complete payload."
)
payload_reuse_column, payload_size_column = st.columns(2)
with payload_reuse_column:
    reuse = (
        st.selectbox(
            "Landmark setup reuse count",
            payload_reuses,
            index=0,
            key="payload_reuse_count",
        )
        if payload_reuses
        else None
    )
with payload_size_column:
    payload_size = st.selectbox(
        "Tree size for payload comparison",
        tree_sizes,
        index=len(tree_sizes) - 1,
        key="payload_tree_size",
    )
payload_rows = []
approach_names = {
    "ecdsa_p256": "ECDSA P-256",
    "mldsa44": "Direct ML-DSA-44",
    "standalone_mtc": "Standalone MTC",
    "landmark_relative_mtc": "Landmark-relative MTC",
}
for approach in approach_names:
    metric = (
        "amortized_authentication_payload_bytes"
        if approach == "landmark_relative_mtc" and reuse is not None
        else "complete_authentication_payload_bytes"
    )
    for row in summary_rows(run, metric):
        if row.get("approach") == approach and (
            metric != "amortized_authentication_payload_bytes"
            or row.get("amortization_count") == reuse
        ):
            payload_rows.append(
                {
                    "Tree size (entries)": row["tree_size"],
                    "Payload (bytes)": row["median"],
                    "Approach": approach_names[approach],
                    "Measurements": row["successful_repetitions"],
                }
            )
if payload_rows:
    payload_frame = pd.DataFrame(payload_rows)
    bar_frame = payload_frame[payload_frame["Tree size (entries)"] == payload_size]
    fig = px.bar(
        bar_frame.sort_values("Payload (bytes)"),
        x="Payload (bytes)",
        y="Approach",
        orientation="h",
        color="Approach",
        color_discrete_map=APPROACH_COLORS,
        text="Payload (bytes)",
        hover_data=["Tree size (entries)", "Measurements"],
    )
    fig.update_traces(texttemplate="%{x:,.0f} B", textposition="outside", cliponaxis=False)
    fig = polish_figure(fig, f"Payload at {payload_size:,} entries", height=300)
    fig.update_layout(showlegend=False, margin={"l": 190, "r": 80, "t": 78, "b": 68})
    st.plotly_chart(
        fig,
        width="stretch",
        theme="streamlit",
        key="payload_bar_chart",
        alt=f"Authentication payload in bytes for {payload_size:,} log entries",
    )
    fig = px.line(
        payload_frame,
        x="Tree size (entries)",
        y="Payload (bytes)",
        color="Approach",
        color_discrete_map=APPROACH_COLORS,
        markers=True,
        hover_data=["Measurements"],
        category_orders={"Tree size (entries)": tree_sizes},
    )
    fig = polish_figure(fig, "Payload as the log grows", height=320)
    fig.update_xaxes(type="category", title_text="Log tree size (entries)")
    st.plotly_chart(
        fig,
        width="stretch",
        theme="streamlit",
        key="payload_trend_chart",
        alt="Authentication payload values at each measured Merkle tree size",
    )
    with st.expander("Landmark payload accounting"):
        components = (
            ("Complete authentication payload", "complete_authentication_payload_bytes"),
            ("Evidence payload", "evidence_payload_bytes"),
            ("Trusted subtree setup payload", "trusted_subtree_setup_payload_bytes"),
            ("External trust anchor public key", "external_trust_anchor_public_key_bytes"),
        )
        component_rows = []
        for label, metric in components:
            match = next(
                (
                    item
                    for item in summary_rows(run, metric)
                    if item.get("approach") == "landmark_relative_mtc"
                    and item.get("tree_size") == payload_size
                ),
                None,
            )
            if match is not None:
                component_rows.append({"Payload component": label, "Bytes": match["median"]})
        if component_rows:
            st.dataframe(
                component_rows,
                hide_index=True,
                width="stretch",
                alt="Measured landmark-relative payload and setup components",
            )
        st.caption(
            "Landmark-relative amortized payload is the evidence payload plus the "
            "trusted setup and trust-anchor material distributed over the selected reuse count."
        )
else:
    st.info("No complete payload measurements are available in this run.")

st.subheader("Verification latency")
st.caption(
    "Complete authentication verification is kept separate from signature-only and "
    "proof-only timings. Median and P95 come from successful repetitions."
)
latency_specs = [
    ("ecdsa_p256", "verification_time_ns", "Signature · ECDSA P-256"),
    ("mldsa44", "verification_time_ns", "Signature · direct ML-DSA-44"),
    ("standalone_mtc", "verification_time_ns", "Complete standalone MTC"),
    ("landmark_relative_mtc", "cold_verification_time_ns", "Landmark-relative · cold"),
    ("landmark_relative_mtc", "warm_verification_time_ns", "Landmark-relative · warm"),
]
latency_size = st.selectbox(
    "Tree size for latency comparison",
    tree_sizes,
    index=len(tree_sizes) - 1,
    key="latency_tree_size",
)
latency_data = []
for approach, metric, label in latency_specs:
    for row in summary_rows(run, metric):
        if row.get("approach") == approach and row.get("tree_size") == latency_size:
            latency_data.extend(
                [
                    {
                        "Verification path": label,
                        "Statistic": "Median",
                        "Latency (ms)": row["median"] / 1_000_000,
                        "Measurements": row["successful_repetitions"],
                    },
                    {
                        "Verification path": label,
                        "Statistic": "P95",
                        "Latency (ms)": row["p95"] / 1_000_000,
                        "Measurements": row["successful_repetitions"],
                    },
                ]
            )
if latency_data:
    fig = px.bar(
        pd.DataFrame(latency_data),
        x="Latency (ms)",
        y="Verification path",
        orientation="h",
        color="Statistic",
        color_discrete_map=APPROACH_COLORS,
        barmode="group",
        hover_data=["Measurements"],
    )
    fig = polish_figure(fig, f"Median and P95 · {latency_size:,} entries", height=430)
    fig.update_layout(legend={"orientation": "h", "x": 0.02, "y": -0.2})
    st.plotly_chart(
        fig,
        width="stretch",
        theme="streamlit",
        key="latency_chart",
        alt="Median and 95th percentile verification latency by authentication path",
    )
else:
    st.info("No verification latency measurements are available for this tree size.")

st.subheader("Landmark amortization")
st.caption(
    "Amortized figures distribute the saved setup cost across reuse counts; total cost "
    "is the per-certificate average multiplied by the number of reused certificates."
)
amort_rows = []
for row in summary_rows(run, "amortized_verification_time_ns"):
    if row.get("approach") == "landmark_relative_mtc":
        count = row.get("amortization_count")
        amort_rows.append(
            {
                "Reuse count": count,
                "Average verification cost (ms/certificate)": row["median"] / 1_000_000,
                "Total verification cost (ms)": row["median"] * count / 1_000_000,
                "Tree size": row["tree_size"],
                "Statistic": "Median",
            }
        )
        amort_rows.append(
            {
                "Reuse count": count,
                "Average verification cost (ms/certificate)": row["p95"] / 1_000_000,
                "Total verification cost (ms)": row["p95"] * count / 1_000_000,
                "Tree size": row["tree_size"],
                "Statistic": "P95",
            }
        )
if amort_rows:
    amort_size = st.selectbox(
        "Tree size for amortization", tree_sizes, index=len(tree_sizes) - 1, key="amort_tree_size"
    )
    chart_data = pd.DataFrame([row for row in amort_rows if row["Tree size"] == amort_size])
    left, right = st.columns(2)
    with left:
        fig = px.line(
            chart_data,
            x="Reuse count",
            y="Average verification cost (ms/certificate)",
            color="Statistic",
            color_discrete_map=APPROACH_COLORS,
            markers=True,
        )
        fig = polish_figure(fig, "Average verification cost per certificate", height=350)
        st.plotly_chart(
            fig,
            width="stretch",
            theme="streamlit",
            key="amort_avg_chart",
        )
    with right:
        fig = px.line(
            chart_data,
            x="Reuse count",
            y="Total verification cost (ms)",
            color="Statistic",
            color_discrete_map=APPROACH_COLORS,
            markers=True,
        )
        fig = polish_figure(fig, "Total verification cost across reused certificates", height=350)
        st.plotly_chart(
            fig,
            width="stretch",
            theme="streamlit",
            key="amort_total_chart",
        )
    cold_warm_rows = []
    for metric, label in (
        ("cold_verification_time_ns", "Cold · setup plus verification"),
        ("warm_verification_time_ns", "Warm · verification only"),
    ):
        for row in summary_rows(run, metric):
            if (
                row.get("approach") == "landmark_relative_mtc"
                and row.get("tree_size") == amort_size
            ):
                cold_warm_rows.extend(
                    [
                        {
                            "Client state": label,
                            "Statistic": "Median",
                            "Latency (ms)": row["median"] / 1_000_000,
                        },
                        {
                            "Client state": label,
                            "Statistic": "P95",
                            "Latency (ms)": row["p95"] / 1_000_000,
                        },
                    ]
                )
    if cold_warm_rows:
        st.caption(
            "Cold clients pay the trusted-subtree installation cost. Warm clients reuse "
            "local trusted setup and perform the evidence verification step."
        )
        fig = px.bar(
            pd.DataFrame(cold_warm_rows),
            x="Client state",
            y="Latency (ms)",
            color="Statistic",
            color_discrete_map=APPROACH_COLORS,
            barmode="group",
        )
        fig = polish_figure(fig, "Cold versus warm landmark verification", height=350)
        st.plotly_chart(
            fig,
            width="stretch",
            theme="streamlit",
            key="cold_warm_chart",
        )
else:
    st.info("This run has no landmark amortization timing measurements.")

st.subheader("Merkle proof scaling")
proof_size = summary_rows(run, "inclusion_proof_size_bytes")
proof_time = summary_rows(run, "proof_verification_time_ns")
proof_data = []
for row in proof_size:
    if row.get("approach") == "merkle_tree":
        proof_data.append(
            {
                "Tree size": row["tree_size"],
                "Proof size (bytes)": row["median"],
                "Measurements": row["successful_repetitions"],
            }
        )
proof_latency = [
    {"Tree size": row["tree_size"], "Proof verification time (ms)": row["median"] / 1_000_000}
    for row in proof_time
    if row.get("approach") == "merkle_tree"
]
if proof_data or proof_latency:
    left, right = st.columns(2)
    with left:
        if proof_data:
            fig = px.line(
                pd.DataFrame(proof_data),
                x="Tree size",
                y="Proof size (bytes)",
                markers=True,
                hover_data=["Measurements"],
                color_discrete_sequence=["#5597D5"],
            )
            fig = polish_figure(fig, "Inclusion proof size", height=350)
            st.plotly_chart(
                fig,
                width="stretch",
                theme="streamlit",
                key="proof_size_chart",
            )
        else:
            st.info("Proof size is unavailable.")
    with right:
        if proof_latency:
            fig = px.line(
                pd.DataFrame(proof_latency),
                x="Tree size",
                y="Proof verification time (ms)",
                markers=True,
                color_discrete_sequence=["#43A88C"],
            )
            fig = polish_figure(fig, "Proof verification time", height=350)
            st.plotly_chart(
                fig,
                width="stretch",
                theme="streamlit",
                key="proof_time_chart",
            )
        else:
            st.info("Proof verification time is unavailable.")
else:
    st.info("No Merkle proof measurements are available.")

st.subheader("Detailed measurements")
table_rows = []
metric_map = [
    (
        "ecdsa_p256",
        "complete_authentication_payload_bytes",
        "verification_time_ns",
        "ECDSA P-256",
        "Signature verification",
    ),
    (
        "mldsa44",
        "complete_authentication_payload_bytes",
        "verification_time_ns",
        "Direct ML-DSA-44",
        "Signature verification",
    ),
    (
        "standalone_mtc",
        "complete_authentication_payload_bytes",
        "verification_time_ns",
        "Standalone MTC",
        "Complete bundle",
    ),
    (
        "landmark_relative_mtc",
        "amortized_authentication_payload_bytes",
        "warm_verification_time_ns",
        "Landmark-relative MTC (warm)",
        "Warm client",
    ),
]
for approach, payload_metric, latency_metric, label, client_state in metric_map:
    payload_items = summary_rows(run, payload_metric)
    latencies = summary_rows(run, latency_metric)
    for size in tree_sizes:
        p = next(
            (
                item
                for item in payload_items
                if item.get("approach") == approach
                and item.get("tree_size") == size
                and (approach != "landmark_relative_mtc" or item.get("amortization_count") == reuse)
            ),
            None,
        )
        v = next(
            (
                item
                for item in latencies
                if item.get("approach") == approach and item.get("tree_size") == size
            ),
            None,
        )
        if p or v:
            setup = next(
                (
                    item
                    for item in summary_rows(run, "trusted_subtree_setup_payload_bytes")
                    if item.get("tree_size") == size and item.get("approach") == approach
                ),
                None,
            )
            setup_time = next(
                (
                    item
                    for item in summary_rows(run, "trusted_subtree_setup_time_ns")
                    if item.get("tree_size") == size and item.get("approach") == approach
                ),
                None,
            )
            distribution_time = next(
                (
                    item
                    for item in summary_rows(run, "landmark_distribution_preparation_time_ns")
                    if item.get("tree_size") == size and item.get("approach") == approach
                ),
                None,
            )
            table_rows.append(
                {
                    "Authentication approach": label,
                    "Tree size": size,
                    "Client state": client_state,
                    "Payload bytes": p.get("median") if p else None,
                    "Median verification (ms)": v.get("median", 0) / 1_000_000 if v else None,
                    "P95 verification (ms)": v.get("p95", 0) / 1_000_000 if v else None,
                    "Measurements": (v or p).get("successful_repetitions"),
                    "Trusted-subtree payload bytes": setup.get("median") if setup else None,
                    "Trusted-subtree setup time (ms)": setup_time.get("median") / 1_000_000
                    if setup_time
                    else None,
                    "Distribution preparation time (ms)": distribution_time.get("median")
                    / 1_000_000
                    if distribution_time
                    else None,
                }
            )
table_frame = pd.DataFrame(table_rows)
if not table_frame.empty:
    primary_columns = [
        "Authentication approach",
        "Tree size",
        "Client state",
        "Payload bytes",
        "Median verification (ms)",
        "P95 verification (ms)",
        "Measurements",
    ]
    st.dataframe(
        table_frame[primary_columns],
        hide_index=True,
        width="stretch",
        column_config={
            "Payload bytes": st.column_config.NumberColumn(format="%.0f"),
            "Median verification (ms)": st.column_config.NumberColumn(format="%.3f"),
            "P95 verification (ms)": st.column_config.NumberColumn(format="%.3f"),
        },
        alt="Authentication payload and verification latency summary by tree size",
    )
    with st.expander("Setup and distribution measurements"):
        detail_columns = [
            "Authentication approach",
            "Tree size",
            "Trusted-subtree payload bytes",
            "Trusted-subtree setup time (ms)",
            "Distribution preparation time (ms)",
        ]
        st.dataframe(
            table_frame[detail_columns],
            hide_index=True,
            width="stretch",
            column_config={
                "Trusted-subtree payload bytes": st.column_config.NumberColumn(format="%.0f"),
                "Trusted-subtree setup time (ms)": st.column_config.NumberColumn(format="%.3f"),
                "Distribution preparation time (ms)": st.column_config.NumberColumn(format="%.3f"),
            },
            alt="Trusted subtree payload, setup time, and distribution preparation measurements",
        )
    st.download_button(
        "Download displayed results as CSV",
        table_frame.to_csv(index=False).encode("utf-8"),
        file_name=f"{run['run_id']}-dashboard-results.csv",
        mime="text/csv",
    )
else:
    st.info("No comparable result rows are available for this run.")

raw_frame = pd.DataFrame(run["raw_rows"])
with st.expander("Raw benchmark data"):
    st.caption(
        "Raw samples, failures, timing phases, and per-repetition values from the selected run."
    )
    st.download_button(
        "Download raw measurements CSV",
        raw_frame.to_csv(index=False).encode("utf-8"),
        file_name=f"{run['run_id']}-raw-measurements.csv",
        mime="text/csv",
    )
with st.expander("Environment and run configuration"):
    st.json({key: value for key, value in environment.items() if key != "configuration"})
    st.json(config)
st.caption(
    "Measurements are from the selected saved run and its recorded environment. Results "
    "describe this prototype's benchmark setup and do not establish general performance claims."
)
