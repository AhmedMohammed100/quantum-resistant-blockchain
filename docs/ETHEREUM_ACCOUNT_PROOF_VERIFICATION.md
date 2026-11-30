# Ethereum Account Proof Verification

QBC's optional `ethereum-proof` extra pins ApeWorX `trie==4.0.0` and `eth-hash[pycryptodome]==0.8.0`. `qr_blockchain.ethereum_account_proof.verify_account_proof` verifies an `eth_getProof` account witness against a caller-supplied 32-byte execution state root. It hashes the 20-byte account address with Ethereum Keccak-256, verifies the Merkle-Patricia proof, decodes the proved account RLP, and compares nonce, balance, storage root, and code hash.

Install the optional dependency and run tests:

```sh
python -m pip install '.[ethereum-proof]'
python -m unittest tests.test_ethereum_account_proof -v
```

The verifier only proves account inclusion relative to the supplied state root. It does not authenticate that root, validate the execution block header, prove consensus finality, or establish operator independence. Those require a separately trusted consensus checkpoint and execution-payload/header linkage. It does not verify storage proofs or ERC-20 balances. This tooling does not affect QBC consensus, migration minting, or v0.1 serialization.
