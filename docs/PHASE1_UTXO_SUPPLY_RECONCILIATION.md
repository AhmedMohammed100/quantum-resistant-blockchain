# Phase 1 UTXO supply reconciliation

**Reviewed base:** main at `0293d21e51e2ed6027ae201cef90446e8e3bb570`.  
**Scope:** v0.1 linear-chain replay accounting. This is a reproducible fixture result, not a report of a live network's circulating supply.

## Independent method

`qr_blockchain.chain_verifier.verify_chain` reconstructs its own UTXO map by walking each block's inputs and outputs. It does not call `NodeService.validate_block`, `NodeService._supply_for_blocks`, `NodeService.supply_snapshot`, or the storage UTXO index.

For each block, it separately derives issued supply as:

```text
genesis allocations
+ scheduled block subsidies
+ migration claim outputs
= issued supply
```

It then sums the independently replayed UTXO map and requires that sum to equal issued supply at every height. Transfer fees are value transferred from spendable inputs to the miner; they are counted as fees paid, not new issuance. The verifier reports the final UTXO amount, issuance categories, total fees, fees paid to miners, and fees burned. An optional emission cap is also checked independently against accumulated scheduled subsidy.

The subsidy schedule is supplied as a callback by the caller. The regression below supplies an explicit schedule for its small test chain instead of calling the node's currency-policy subsidy method, so the fixture's expected issuance does not reuse the accounting calculation under review.

## Reproducible fixture calculation

The independent verifier test constructs a short chain with:

| Component | Amount in fixture base units |
|---|---:|
| Genesis allocation | 1,000 |
| Scheduled subsidies (heights 1–3) | 30 |
| Migration claim output | 25 |
| **Independently expected issued supply** | **1,055** |
| **Independently replayed final UTXO sum** | **1,055** |
| Transaction fees | 1 |
| Fees paid to miner | 1 |
| Fees burned | 0 |

The test compares these independently produced fields with `NodeService.supply_snapshot()`'s genesis, subsidy, migration, theoretical-supply, UTXO-supply, and fee-accounting figures. Thus a discrepancy between replayed UTXOs and the node's accounting report fails the regression.

Command used in CI:

```text
python -W error::ResourceWarning -m unittest tests.test_independent_chain_verifier -v
```

## Allocation model reconciliation

The protocol allocation model has three mintable source categories:

```text
genesis cap       125,000,000 QBC
emission cap      175,000,000 QBC
migration cap     200,000,000 QBC
                  -----------------
maximum supply    500,000,000 QBC
```

The treasury, security reserve, and public-goods allocations (75,000,000 + 25,000,000 + 25,000,000 QBC) are suballocations within the 125,000,000 QBC genesis cap. They must not be added again to issuance.

## Limits

The repository contains no authoritative exported production-chain database or pinned live-chain snapshot, so the fixture does not establish an actual deployed network's total UTXO supply. The independent verifier checks linear exported histories; fork choice, omitted branches, source-chain truth for migration proofs, and cryptographic implementation assurance remain outside this calculation. Production reporting should run the verifier against an authenticated, retained export from the exact reviewed chain head and preserve the export hash, chain ID, manifest/configuration, and tool revision.
