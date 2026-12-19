"""RFC 9162 Merkle Tree construction and inclusion-proof generation."""

from collections.abc import Iterable

from mtc_lab.merkle.hashing import hash_leaf, hash_node, sha256
from mtc_lab.merkle.proofs import InclusionProof


class MerkleTree:
    """An appendable RFC 9162 Merkle tree over an ordered sequence of byte entries."""

    def __init__(self, entries: Iterable[bytes] = ()) -> None:
        """Initialize a tree from byte entries, preserving their order."""
        self._entries: list[bytes] = []
        for entry in entries:
            self._validate_entry(entry)
            self._entries.append(entry)

    @staticmethod
    def _validate_entry(entry: bytes) -> None:
        if not isinstance(entry, bytes):
            raise TypeError("Merkle tree entries must be bytes")

    @staticmethod
    def _largest_power_of_two_less_than(count: int) -> int:
        """Return the largest power of two strictly smaller than count (> 1)."""
        return 1 << ((count - 1).bit_length() - 1)

    @classmethod
    def _merkle_hash(cls, entries: tuple[bytes, ...]) -> bytes:
        count = len(entries)
        if count == 0:
            return sha256(b"")
        if count == 1:
            return hash_leaf(entries[0])
        split = cls._largest_power_of_two_less_than(count)
        return hash_node(
            cls._merkle_hash(entries[:split]),
            cls._merkle_hash(entries[split:]),
        )

    @classmethod
    def _inclusion_path(
        cls,
        entries: tuple[bytes, ...],
        leaf_index: int,
    ) -> tuple[bytes, ...]:
        count = len(entries)
        if count == 1:
            return ()
        split = cls._largest_power_of_two_less_than(count)
        if leaf_index < split:
            return cls._inclusion_path(entries[:split], leaf_index) + (
                cls._merkle_hash(entries[split:]),
            )
        return cls._inclusion_path(entries[split:], leaf_index - split) + (
            cls._merkle_hash(entries[:split]),
        )

    def append(self, entry: bytes) -> None:
        """Append one byte entry to the tree."""
        self._validate_entry(entry)
        self._entries.append(entry)

    @property
    def size(self) -> int:
        """Return the number of leaves in the tree."""
        return len(self._entries)

    def __len__(self) -> int:
        """Return the number of leaves in the tree."""
        return self.size

    @property
    def root_hash(self) -> bytes:
        """Return the RFC 9162 Merkle Tree Hash of all entries."""
        return self._merkle_hash(tuple(self._entries))

    def get_leaf(self, index: int) -> bytes:
        """Return the entry at *index*, raising IndexError if it is out of range."""
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("leaf index must be an integer")
        if index < 0 or index >= self.size:
            raise IndexError("leaf index is outside the tree")
        return self._entries[index]

    def inclusion_proof(self, leaf_index: int) -> InclusionProof:
        """Generate the shortest RFC 9162 inclusion path for *leaf_index*."""
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
            raise TypeError("leaf index must be an integer")
        if leaf_index < 0 or leaf_index >= self.size:
            raise IndexError("leaf index is outside the tree")
        entries = tuple(self._entries)
        return InclusionProof(
            leaf_index=leaf_index,
            tree_size=self.size,
            inclusion_path=self._inclusion_path(entries, leaf_index),
        )
