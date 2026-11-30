"""Verify Ethereum account inclusion proofs against a supplied execution state root."""

from __future__ import annotations

from typing import Any

import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie


def _uint_bytes(value: int, name: str) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")


def verify_account_proof(
    *, state_root: bytes, address: bytes, account_proof: list[bytes],
    balance: int, nonce: int, storage_root: bytes, code_hash: bytes,
) -> bool:
    """Verify eth_getProof account fields against an already-authenticated state root.

    Header authenticity/finality is intentionally outside this function.
    """
    if not isinstance(state_root, bytes) or len(state_root) != 32:
        raise ValueError("state_root must be 32 bytes")
    if not isinstance(address, bytes) or len(address) != 20:
        raise ValueError("address must be 20 bytes")
    if not isinstance(storage_root, bytes) or len(storage_root) != 32:
        raise ValueError("storage_root must be 32 bytes")
    if not isinstance(code_hash, bytes) or len(code_hash) != 32:
        raise ValueError("code_hash must be 32 bytes")
    if not isinstance(account_proof, list) or not account_proof or any(not isinstance(n, bytes) or not n for n in account_proof):
        raise ValueError("account_proof must be a non-empty list of encoded trie nodes")
    expected = [_uint_bytes(nonce, "nonce"), _uint_bytes(balance, "balance"), storage_root, code_hash]
    try:
        decoded_nodes = [rlp.decode(node, strict=True) for node in account_proof]
        encoded_account = HexaryTrie.get_from_proof(state_root, keccak(address), decoded_nodes)
    except Exception as exc:
        raise ValueError("account proof does not verify against state_root") from exc
    if not encoded_account:
        raise ValueError("account proof establishes non-inclusion, not an account")
    try:
        decoded = rlp.decode(encoded_account, strict=True)
    except Exception as exc:
        raise ValueError("proved account value is not valid RLP") from exc
    if not isinstance(decoded, list) or len(decoded) != 4 or decoded != expected:
        raise ValueError("proved account fields do not match eth_getProof response")
    return True


def verify_account_proof_hex(*, state_root: str, address: str, account_proof: list[str], balance: int, nonce: int, storage_root: str, code_hash: str) -> bool:
    """Hex-string adapter for RPC artifacts."""
    def decode(value: Any, name: str, size: int | None = None) -> bytes:
        if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
            raise ValueError(f"{name} must be 0x-prefixed even-length hex")
        try:
            raw = bytes.fromhex(value[2:])
        except ValueError as exc:
            raise ValueError(f"{name} must be hex") from exc
        if size is not None and len(raw) != size:
            raise ValueError(f"{name} must be {size} bytes")
        return raw
    return verify_account_proof(state_root=decode(state_root,"state_root",32), address=decode(address,"address",20), account_proof=[decode(n,"account_proof node") for n in account_proof], balance=balance, nonce=nonce, storage_root=decode(storage_root,"storage_root",32), code_hash=decode(code_hash,"code_hash",32))
