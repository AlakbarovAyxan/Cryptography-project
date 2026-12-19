"""MTC subtree models and draft-09 subtree proof algorithms."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from mtc_lab.merkle import InclusionProof, MerkleTree, verify_inclusion_proof
from mtc_lab.merkle.hashing import hash_node, sha256

_HASH_SIZE = 32
_UINT64_MAX = (1 << 64) - 1


def _valid_u64(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _UINT64_MAX


def is_valid_subtree_range(start: int, end: int, tree_size: int) -> bool:
    """Return whether [start, end) is a draft-09 valid subtree of a tree size."""
    if not all(_valid_u64(value) for value in (start, end, tree_size)):
        return False
    if not 0 <= start <= end <= tree_size:
        return False
    subtree_size = end - start
    bit_ceil = 1 if subtree_size <= 1 else 1 << (subtree_size - 1).bit_length()
    return start % bit_ceil == 0


@dataclass(frozen=True)
class Subtree:
    """An immutable hash commitment to a valid half-open range in one log."""

    log_origin: bytes
    start: int
    end: int
    tree_size: int
    subtree_hash: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.log_origin, bytes) or not 1 <= len(self.log_origin) <= 255:
            raise ValueError("log_origin must contain 1 through 255 bytes")
        if not is_valid_subtree_range(self.start, self.end, self.tree_size):
            raise ValueError("range is not a valid subtree of the stated tree size")
        if not isinstance(self.subtree_hash, bytes) or len(self.subtree_hash) != _HASH_SIZE:
            raise ValueError("subtree_hash must be a 32-byte SHA-256 digest")


@dataclass(frozen=True)
class SubtreeInclusionProof:
    """An absolute leaf index and RFC 9162 path for a particular subtree range."""

    log_origin: bytes
    start: int
    end: int
    tree_size: int
    index: int
    inclusion_path: tuple[bytes, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "inclusion_path", tuple(self.inclusion_path))


@dataclass(frozen=True)
class SubtreeConsistencyProof:
    """The RFC 9162-style path proving a subtree is present in a larger tree."""

    log_origin: bytes
    start: int
    end: int
    tree_size: int
    consistency_path: tuple[bytes, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "consistency_path", tuple(self.consistency_path))


def _entries_tuple(entries: Iterable[bytes]) -> tuple[bytes, ...]:
    if isinstance(entries, (bytes, bytearray, str)):
        raise TypeError("entries must be an iterable of byte strings, not a byte string")
    values = tuple(entries)
    if any(not isinstance(value, bytes) for value in values):
        raise TypeError("all Merkle Tree entries must be bytes")
    return values


def _mth(entries: tuple[bytes, ...]) -> bytes:
    return MerkleTree(entries).root_hash


def create_subtree(
    entries: Iterable[bytes],
    log_origin: bytes,
    start: int,
    end: int,
) -> Subtree:
    """Compute a draft-09 valid subtree hash from an ordered full-tree entry list."""
    values = _entries_tuple(entries)
    if not is_valid_subtree_range(start, end, len(values)):
        raise ValueError("range is not a valid subtree of the supplied entries")
    return Subtree(log_origin, start, end, len(values), _mth(values[start:end]))


def generate_subtree_inclusion_proof(
    entries: Iterable[bytes],
    subtree: Subtree,
    index: int,
) -> SubtreeInclusionProof:
    """Generate an inclusion path for an absolute entry index within *subtree*."""
    values = _entries_tuple(entries)
    if not isinstance(subtree, Subtree):
        raise TypeError("subtree must be a Subtree")
    if subtree.tree_size > len(values) or not is_valid_subtree_range(
        subtree.start, subtree.end, len(values)
    ):
        raise ValueError("subtree range is not valid for the supplied entries")
    if not subtree.start <= index < subtree.end:
        raise IndexError("index is outside the subtree")
    if _mth(values[subtree.start : subtree.end]) != subtree.subtree_hash:
        raise ValueError("subtree hash does not match the supplied entries")
    relative_index = index - subtree.start
    path = MerkleTree(values[subtree.start : subtree.end]).inclusion_proof(relative_index)
    return SubtreeInclusionProof(
        subtree.log_origin,
        subtree.start,
        subtree.end,
        subtree.tree_size,
        index,
        path.inclusion_path,
    )


def verify_subtree_inclusion_proof(
    entry_data: bytes,
    proof: SubtreeInclusionProof,
    subtree: Subtree,
) -> bool:
    """Verify a subtree inclusion path using the existing RFC 9162 verifier."""
    if not isinstance(entry_data, bytes) or not isinstance(proof, SubtreeInclusionProof):
        return False
    if not isinstance(subtree, Subtree):
        return False
    if (
        proof.log_origin != subtree.log_origin
        or proof.start != subtree.start
        or proof.end != subtree.end
        or proof.tree_size != subtree.tree_size
        or not is_valid_subtree_range(proof.start, proof.end, proof.tree_size)
        or not isinstance(proof.index, int)
        or isinstance(proof.index, bool)
        or not proof.start <= proof.index < proof.end
    ):
        return False
    try:
        relative = InclusionProof(
            leaf_index=proof.index - proof.start,
            tree_size=proof.end - proof.start,
            inclusion_path=proof.inclusion_path,
        )
        return verify_inclusion_proof(entry_data, relative, subtree.subtree_hash)
    except (TypeError, ValueError):
        return False


def _largest_power_of_two_less_than(count: int) -> int:
    return 1 << ((count - 1).bit_length() - 1)


def _subtree_subproof(
    start: int,
    end: int,
    entries: tuple[bytes, ...],
    known_subtree_hash: bool,
) -> tuple[bytes, ...]:
    count = len(entries)
    if start == 0 and end == count:
        return () if known_subtree_hash else (_mth(entries),)

    split = _largest_power_of_two_less_than(count)
    if end <= split:
        return _subtree_subproof(start, end, entries[:split], known_subtree_hash) + (
            _mth(entries[split:]),
        )
    if split <= start:
        return _subtree_subproof(
            start - split, end - split, entries[split:], known_subtree_hash
        ) + (_mth(entries[:split]),)
    # For a valid range crossing the split, start must be zero.
    if start != 0:
        raise ValueError("invalid subtree range crosses a tree split")
    return _subtree_subproof(0, end - split, entries[split:], False) + (_mth(entries[:split]),)


def generate_subtree_consistency_proof(
    entries: Iterable[bytes],
    subtree: Subtree,
) -> SubtreeConsistencyProof:
    """Generate the Section 4.4.1 proof for *subtree* into the supplied tree."""
    values = _entries_tuple(entries)
    if not isinstance(subtree, Subtree):
        raise TypeError("subtree must be a Subtree")
    if subtree.end > len(values) or not is_valid_subtree_range(
        subtree.start, subtree.end, len(values)
    ):
        raise ValueError("subtree range is not valid for the supplied larger tree")
    if _mth(values[subtree.start : subtree.end]) != subtree.subtree_hash:
        raise ValueError("subtree hash does not match the supplied entries")
    path = (
        ()
        if subtree.start == subtree.end
        else _subtree_subproof(subtree.start, subtree.end, values, True)
    )
    return SubtreeConsistencyProof(
        subtree.log_origin,
        subtree.start,
        subtree.end,
        len(values),
        path,
    )


def verify_subtree_consistency_proof(
    subtree: Subtree,
    proof: SubtreeConsistencyProof,
    expected_root: bytes,
    expected_tree_size: int,
) -> bool:
    """Verify draft-09 Section 4.4.3, reconstructing subtree and full-tree roots."""
    if not isinstance(subtree, Subtree) or not isinstance(proof, SubtreeConsistencyProof):
        return False
    if not isinstance(expected_root, bytes) or len(expected_root) != _HASH_SIZE:
        return False
    if not _valid_u64(expected_tree_size) or expected_tree_size < subtree.end:
        return False
    if (
        proof.log_origin != subtree.log_origin
        or proof.start != subtree.start
        or proof.end != subtree.end
        or proof.tree_size != expected_tree_size
        or not is_valid_subtree_range(proof.start, proof.end, expected_tree_size)
        or any(
            not isinstance(node, bytes) or len(node) != _HASH_SIZE
            for node in proof.consistency_path
        )
    ):
        return False

    if subtree.start == subtree.end:
        return not proof.consistency_path and subtree.subtree_hash == sha256(b"")

    fn = subtree.start
    sn = subtree.end - 1
    tn = expected_tree_size - 1

    if sn == tn:
        while fn != sn:
            fn >>= 1
            sn >>= 1
            tn >>= 1
    else:
        while fn != sn and (sn & 1) == 1:
            fn >>= 1
            sn >>= 1
            tn >>= 1

    path = proof.consistency_path
    offset = 0
    if fn == sn:
        fr = sr = subtree.subtree_hash
    else:
        if not path:
            return False
        fr = sr = path[0]
        offset = 1

    for node in path[offset:]:
        if tn == 0:
            return False
        if (sn & 1) == 1 or sn == tn:
            if fn < sn:
                fr = hash_node(node, fr)
            sr = hash_node(node, sr)
            while (sn & 1) == 0:
                fn >>= 1
                sn >>= 1
                tn >>= 1
        else:
            sr = hash_node(sr, node)
        fn >>= 1
        sn >>= 1
        tn >>= 1

    return tn == 0 and fr == subtree.subtree_hash and sr == expected_root
