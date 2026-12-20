"""Display the live Merkle tree and its selected inclusion path."""

from __future__ import annotations

import json

import streamlit as st

from mtc_lab.application import get_demo_state
from mtc_lab.ca.serialization import serialize_log_entry
from mtc_lab.merkle.hashing import hash_leaf, hash_node
from mtc_lab.merkle.proofs import verify_inclusion_proof


def _tree_diagram(
    entries: tuple[bytes, ...], labels: dict[int, str], selected_index: int
) -> tuple[str, bytes]:
    """Build a display-only Graphviz view from the same entries and hash primitives."""
    nodes = [
        "digraph MerkleTree {",
        "rankdir=BT;",
        'graph [bgcolor="transparent", pad="0.22", nodesep="0.22", ranksep="0.48", '
        "splines=polyline];",
        'node [shape=box, style="rounded,filled", fontname="Arial", fontsize=10, '
        'fontcolor="#E8EEF7", margin="0.12,0.08"];',
        'edge [color="#34445A", arrowsize=0.65, penwidth=1.1];',
    ]
    path_nodes: set[str] = set()
    sibling_nodes: set[str] = set()

    def add_subtree(start: int, subtree_entries: tuple[bytes, ...]) -> tuple[str, bytes]:
        count = len(subtree_entries)
        end = start + count
        is_selected_branch = start <= selected_index < end
        if count == 1:
            node_id = f"leaf_{start}"
            digest = hash_leaf(subtree_entries[0])
            label = f"Leaf {start} · {labels.get(start, 'Record')}\n{digest.hex()[:20]}…"
            style = (
                'fillcolor="#193B33", color="#43A88C", penwidth=2.4'
                if is_selected_branch
                else 'fillcolor="#111C2E", color="#34445A"'
            )
            nodes.append(f"{node_id} [label={json.dumps(label, ensure_ascii=False)}, {style}];")
            if is_selected_branch:
                path_nodes.add(node_id)
            return node_id, digest

        split = 1 << ((count - 1).bit_length() - 1)
        left_id, left_hash = add_subtree(start, subtree_entries[:split])
        right_id, right_hash = add_subtree(start + split, subtree_entries[split:])
        digest = hash_node(left_hash, right_hash)
        node_id = f"node_{start}_{end}"
        is_root = start == 0 and end == len(entries)
        label = f"{'Root' if is_root else 'Parent'} · [{start}, {end})\n{digest.hex()[:20]}…"
        if is_root:
            style = 'fillcolor="#172A42", color="#5597D5", penwidth=2.2'
        elif is_selected_branch:
            style = 'fillcolor="#172C40", color="#5597D5", penwidth=2.0'
        else:
            style = 'fillcolor="#111C2E", color="#34445A"'
        nodes.append(f"{node_id} [label={json.dumps(label, ensure_ascii=False)}, {style}];")
        if is_selected_branch:
            path_nodes.add(node_id)
            if selected_index < start + split:
                sibling_nodes.add(right_id)
                nodes.append(f'"{left_id}" -> "{node_id}" [color="#43A88C", penwidth=2.4];')
                nodes.append(f'"{right_id}" -> "{node_id}" [color="#D1A35F", penwidth=1.8];')
            else:
                sibling_nodes.add(left_id)
                nodes.append(f'"{left_id}" -> "{node_id}" [color="#D1A35F", penwidth=1.8];')
                nodes.append(f'"{right_id}" -> "{node_id}" [color="#43A88C", penwidth=2.4];')
        else:
            nodes.append(f'"{left_id}" -> "{node_id}";')
            nodes.append(f'"{right_id}" -> "{node_id}";')
        return node_id, digest

    root_id, root_hash = add_subtree(0, entries)
    if len(entries) == 1:
        nodes.append(
            f'root [label="Root · tree size 1\\n{root_hash.hex()[:20]}…", '
            'fillcolor="#172A42", color="#5597D5", penwidth=2.2];'
        )
        nodes.append(f'"{root_id}" -> root [color="#43A88C", penwidth=2.4];')
        path_nodes.add("root")
    for node_id in sibling_nodes:
        nodes.append(
            f'{node_id} [color="#D1A35F", penwidth=2.0, '
            'tooltip="Sibling subtree in selected proof"];'
        )
    nodes.append(f"// Selected path nodes: {', '.join(sorted(path_nodes))}")
    nodes.append("}")
    return "\n".join(nodes), root_hash


state = get_demo_state(st.session_state)
snapshot = state.log.get_snapshot()
st.title("Merkle tree", icon=":material/account_tree:")
st.caption(
    "A Merkle tree links digital fingerprints so an individual record can be checked "
    "efficiently against one root hash."
)
metric_columns = st.columns(2)
metric_columns[0].metric("Tree size", snapshot.tree_size, border=True)
metric_columns[1].metric(
    "Current root",
    f"{snapshot.root_hash.hex()[:12]}…{snapshot.root_hash.hex()[-8:]}",
    border=True,
)

if not snapshot.tree_size:
    st.info("The log is empty. Add a record on Certificate issuance to see the tree.")
else:
    records = state.log.get_entries_snapshot()
    entries = tuple(serialize_log_entry(record.entry) for record in records)
    index = st.selectbox(
        "Select a log record",
        range(snapshot.tree_size),
        format_func=lambda i: f"{i}: {state.labels.get(i, 'Record')}",
        help="Selecting a different record highlights its leaf and proof path.",
    )
    proof = state.log.get_inclusion_proof(index)
    if snapshot.tree_size <= 15:
        graph, displayed_root = _tree_diagram(entries, state.labels, index)
        st.graphviz_chart(
            graph,
            width="stretch",
            height=350 if snapshot.tree_size <= 3 else 420 if snapshot.tree_size <= 7 else 520,
            alt=(
                "All current log leaves and parent hashes, with the selected "
                "inclusion path highlighted"
            ),
        )
        st.caption(
            "Green marks the selected record and its path. Amber outlines mark the "
            "sibling subtrees used by the inclusion proof. The diagram is built from "
            "the current session's log entries."
        )
    else:
        st.info(
            "This log has more than 15 entries. The compact view below focuses on the "
            "selected record and its proof siblings to keep the diagram readable."
        )
        current = hash_leaf(entries[index])
        fn, sn = proof.leaf_index, proof.tree_size - 1
        lines = [
            "digraph MerkleProof {",
            "rankdir=BT;",
            'graph [bgcolor="transparent", pad="0.2", nodesep="0.35", ranksep="0.55"];',
            'node [shape=box, style="rounded,filled", fontname="Arial", fontsize=10, '
            'fontcolor="#E8EEF7"];',
            f'leaf [label="Selected leaf {index}\\n{current.hex()[:20]}…", '
            'fillcolor="#193B33", color="#43A88C"];',
        ]
        previous = "leaf"
        for level, sibling in enumerate(proof.inclusion_path):
            sibling_id, parent_id = f"sibling_{level}", f"path_{level}"
            sibling_left = (fn & 1) == 1 or fn == sn
            current = hash_node(sibling, current) if sibling_left else hash_node(current, sibling)
            lines.extend(
                [
                    f'{sibling_id} [label="Sibling · level {level}\\n{sibling.hex()[:20]}…", '
                    'fillcolor="#302A1E", color="#D1A35F"];',
                    f'{parent_id} [label="Path hash · level {level + 1}\\n{current.hex()[:20]}…", '
                    'fillcolor="#172C40", color="#5597D5"];',
                    f'"{sibling_id}" -> "{parent_id}";',
                    f'"{previous}" -> "{parent_id}" [color="#43A88C", penwidth=2.2];',
                ]
            )
            previous = parent_id
            if sibling_left and not (fn & 1):
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
            fn >>= 1
            sn >>= 1
        lines.append(
            f'root [label="Merkle root\\n{snapshot.root_hash.hex()[:20]}…", '
            'fillcolor="#172A42", color="#5597D5"];'
        )
        lines.append(f'"{previous}" -> root [color="#43A88C", penwidth=2.4];')
        lines.append("}")
        st.graphviz_chart(
            "\n".join(lines),
            width="stretch",
            alt="Selected leaf, sibling hashes, and path to the Merkle root",
        )
        displayed_root = current

    proof_valid = verify_inclusion_proof(entries[index], proof, snapshot.root_hash)
    if displayed_root == snapshot.root_hash and proof_valid:
        st.success("The selected inclusion proof reaches the current Merkle root.")
    else:
        st.error("The selected proof does not match the current log root.")

    st.write(
        f"**Proof index:** {proof.leaf_index} · **Sibling hashes:** {len(proof.inclusion_path)}"
    )
    with st.expander("Technical proof details"):
        st.caption(
            "An inclusion proof is the sibling hash sequence needed to recompute the "
            "root for one selected log entry. Inclusion alone does not prove CA identity."
        )
        st.dataframe(
            [
                {"Level": level, "Sibling hash": node.hex()}
                for level, node in enumerate(proof.inclusion_path)
            ],
            hide_index=True,
            width="stretch",
            alt="Sibling hashes in the selected entry's Merkle inclusion proof",
        )
        st.write("**Full root hash**")
        st.code(snapshot.root_hash.hex(), language=None)
