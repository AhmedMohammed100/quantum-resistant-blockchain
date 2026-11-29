# Bitcoin Mainnet UTXO Evidence Capture

scripts/verify_bitcoin_utxo_evidence.py validates a saved, paired Bitcoin Core
UTXO scan artifact and later observations of the scan's block anchor. It is an
offline evidence checker. It does not call Bitcoin Core or import QBC node code.

## Capture workflow

Use two independently operated, fully synchronized Bitcoin Core mainnet nodes.
Use the same reviewed output descriptors on each. For each operator, retain:

1. getblockchaininfo chain and height when the scantxoutset result is captured.
2. The complete successful scantxoutset start result, including height,
   bestblock, unspents, total_amount, and every output's descriptor.
3. getblockhash for the scan result height and verbose getblockheader for that
   hash, captured close to the scan.
4. After the agreed confirmation delay, another getblockhash at the original
   scan height and verbose getblockheader for the original anchor.

Place the exact RPC results in the schema illustrated by
tests/fixtures/bitcoin-utxo-evidence-v1.json. Do not replace amounts with
rounded display values. The verifier converts BTC amounts to integer satoshis
and rejects values below one satoshi.

Run:

```sh
python scripts/verify_bitcoin_utxo_evidence.py --input path/to/evidence.json
python -m unittest discover -s tests -p "test_bitcoin_utxo_evidence.py" -v
```

The verifier requires two distinct operator IDs, matching successful scans at
the same block, identical normalized UTXO sets and totals, internally
consistent output heights and confirmation counts, and later active-chain
observations that meet the configured anchor depth. It produces a deterministic
evidence hash over the normalized result.

## Limits and trust assumptions

Bitcoin Core documents scantxoutset as scanning the UTXO set for supplied
descriptors; its output is bounded by those descriptors. A successful scan
therefore does not prove descriptor coverage is complete, prove ownership, or
show that every eligible address was included. This artifact is not a QBC
migration snapshot and does not convert BTC to QBC.

The verifier checks captured RPC fields for agreement and consistency. It does
not independently validate Bitcoin headers, proof of work, chain selection,
descriptor checksums, or the operators' independence. The node's reported
confirmation depth is evidence of its current active-chain view, not absolute
finality; future reorganization remains possible. External source ownership
proofs, source-address linkage review, checkpoint policy, snapshot quorum, and
the conversion decision remain separate gates.

The fixture uses synthetic block and transaction identifiers to exercise the
schema. It is not live mainnet evidence. This tooling does not alter QBC
consensus, the migration profile, or v0.1 serialization and hashes.

