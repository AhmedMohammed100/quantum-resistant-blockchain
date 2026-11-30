# Ethereum Mainnet Native Balance Evidence

This offline checker compares saved JSON-RPC observations of an account's native ETH balance on Ethereum mainnet (chain ID 1). ERC-20 balances and arbitrary contract storage are out of scope.

Each capture records a `finalized` block tag, the block number/hash/stateRoot, an `eth_getProof` response for the requested account, and the block hash to which the proof query was pinned. Prefer EIP-1898 block-hash requests with `requireCanonical: true` where supported; retain exact requests and responses.

Run:
```sh
python scripts/verify_ethereum_account_evidence.py --input evidence.json
python -m unittest discover -s tests -p "test_ethereum_account_evidence.py" -v
```

The verifier checks formats and agreement on network, account, anchor, state root, native balance, and proof response. It emits a deterministic evidence digest and balance in wei.

## Trust limits

This tool does not cryptographically verify the Merkle-Patricia proof against the state root, authenticate the execution header or consensus finality, or establish operator independence. Its output is paired RPC consistency evidence, not independent chain truth or proof of account ownership. Independent verification would require a trusted consensus checkpoint, authenticated consensus-to-execution header linkage, and an account-trie proof verifier.

This is not a QBC migration snapshot and does not authorize conversion or minting. No consensus or v0.1 behavior changes.
