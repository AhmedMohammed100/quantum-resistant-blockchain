"""Small, strict SSZ Merkle branch verification primitive for Ethereum proofs."""

from __future__ import annotations

import hashlib


def verify_ssz_merkle_branch(
    *, leaf_root: bytes, branch: list[bytes], generalized_index: int, expected_root: bytes
) -> bool:
    """Verify a SHA-256 SSZ Merkle branch using its generalized index.

    This proves only that ``leaf_root`` is included under ``expected_root``. It
    does not establish that the root is a finalized Beacon Chain state root.
    """
    if not isinstance(leaf_root, bytes) or len(leaf_root) != 32:
        raise ValueError("leaf_root must be exactly 32 bytes")
    if not isinstance(expected_root, bytes) or len(expected_root) != 32:
        raise ValueError("expected_root must be exactly 32 bytes")
    if isinstance(generalized_index, bool) or not isinstance(generalized_index, int) or generalized_index < 2:
        raise ValueError("generalized_index must be an integer >= 2")
    depth = generalized_index.bit_length() - 1
    if depth > 63 or not isinstance(branch, list) or len(branch) != depth:
        raise ValueError("branch length must equal generalized-index depth (maximum 63)")
    if any(not isinstance(node, bytes) or len(node) != 32 for node in branch):
        raise ValueError("each branch node must be exactly 32 bytes")

    value = leaf_root
    index = generalized_index
    for sibling in branch:
        pair = sibling + value if index & 1 else value + sibling
        value = hashlib.sha256(pair).digest()
        index >>= 1
    if index != 1:
        raise ValueError("generalized_index did not resolve to the tree root")
    if value != expected_root:
        raise ValueError("SSZ Merkle branch does not match expected_root")
    return True
