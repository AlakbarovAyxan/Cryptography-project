"""Immutable Merkle inclusion proof data and RFC 9162 verification."""

from dataclasses import dataclass

from mtc_lab.merkle.hashing import hash_leaf, hash_node

_HASH_SIZE = 32


@dataclass(frozen=True)
class InclusionProof:
    """A leaf position, tree size, and ordered sibling hashes for inclusion verification."""

    leaf_index: int
    tree_size: int
    inclusion_path: tuple[bytes, ...]

    def __post_init__(self) -> None:
        """Store the path as a tuple so the proof remains immutable."""
        object.__setattr__(self, "inclusion_path", tuple(self.inclusion_path))


def verify_inclusion_proof(
    leaf_data: bytes,
    proof: InclusionProof,
    expected_root: bytes,
) -> bool:
    """Return whether *leaf_data* is included under *expected_root* per RFC 9162."""
    if not isinstance(leaf_data, bytes) or not isinstance(proof, InclusionProof):
        return False
    if not isinstance(expected_root, bytes) or len(expected_root) != _HASH_SIZE:
        return False
    if (
        not isinstance(proof.leaf_index, int)
        or isinstance(proof.leaf_index, bool)
        or not isinstance(proof.tree_size, int)
        or isinstance(proof.tree_size, bool)
        or proof.tree_size <= 0
        or proof.leaf_index < 0
        or proof.leaf_index >= proof.tree_size
    ):
        return False
    if not isinstance(proof.inclusion_path, tuple):
        return False
    if any(not isinstance(node, bytes) or len(node) != _HASH_SIZE for node in proof.inclusion_path):
        return False

    fn = proof.leaf_index
    sn = proof.tree_size - 1
    root = hash_leaf(leaf_data)

    for sibling in proof.inclusion_path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            root = hash_node(sibling, root)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            root = hash_node(root, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and root == expected_root
