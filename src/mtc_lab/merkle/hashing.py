"""Domain-separated SHA-256 helpers for Merkle Tree Hashes."""

from hashlib import sha256 as _sha256

_HASH_SIZE = 32
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of *data*."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return _sha256(data).digest()


def hash_leaf(data: bytes) -> bytes:
    """Hash a leaf entry using the RFC 9162 leaf prefix."""
    if not isinstance(data, bytes):
        raise TypeError("leaf data must be bytes")
    return sha256(_LEAF_PREFIX + data)


def hash_node(left: bytes, right: bytes) -> bytes:
    """Hash two child digests using the RFC 9162 internal-node prefix."""
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        raise TypeError("child hashes must be bytes")
    if len(left) != _HASH_SIZE or len(right) != _HASH_SIZE:
        raise ValueError("child hashes must each be 32 bytes")
    return sha256(_NODE_PREFIX + left + right)
