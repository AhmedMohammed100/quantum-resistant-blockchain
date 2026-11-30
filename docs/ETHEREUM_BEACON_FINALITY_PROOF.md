# Ethereum Beacon light-client verification

QBC now has an opt-in verification core for Ethereum Beacon light-client bootstraps and full `LightClientUpdate` objects. It verifies the trusted checkpoint root, current sync committee inclusion, fork-specific sync-committee signing domain, BLS fast aggregate signature, finality and next-committee branches, participation thresholds, and (from Capella onward) the execution-payload-header branch under the beacon block body root.

This is a standalone library feature. It is not called by QBC block validation, migration minting, v0.1 serialization, hashes, or consensus. Callers must not treat an unverified provider-supplied root as a trusted checkpoint.

## Trust and configuration

The caller must supply the chain's genesis time, genesis validators root, slots per epoch, and complete fork schedule, plus a trusted beacon block root from an operator-reviewed finalized checkpoint within the network's weak-subjectivity period. These are chain-specific values and are intentionally not guessed or selected from an RPC response. The caller also supplies the current slot from a trusted local clock.

The verifier supports the stable Altair, Bellatrix, Capella, Deneb, Electra, and Fulu light-client header layouts. Electra and Fulu use their updated BeaconState generalized indices. Unknown forks (including currently unstable Gloas) are rejected until their stable consensus schemas are implemented. Execution payload header schema is selected from the configured fork at the header's slot.

Install the optional pinned dependency with `python -m pip install '.[ethereum-proof]'`. The BLS provider is `py_ecc==8.0.0`; cryptographic failures raise `ValueError` and do not trigger a fallback verifier.

## API outline

`LightClientConfig` holds the immutable chain parameters. `LightClientStore.initialize(...)` accepts a bootstrap and the independently configured trusted root. `LightClientStore.process_update(update, current_slot=...)` validates a full update before changing the stored finalized/optimistic headers or sync committees. Input objects use dictionaries matching the consensus container field names; byte fields may be `bytes` or `0x`-prefixed hex.

Run the focused tests with:

```sh
python -m unittest tests.test_ethereum_ssz tests.test_ethereum_light_client -v
```

## Validation boundary

The tests cover generated BLS positive/negative signatures, fork-domain index selection, checkpoint bootstrap, a finalized update, mutation rejection, and Capella+ execution header linkage. These generated fixtures are regression tests, not Ethereum consensus-spec official test vectors or independent-client differential tests. This implementation does not fetch peer updates, calculate the current slot, validate weak-subjectivity checkpoint age, implement fork choice, or connect to QBC migration policy. Before using it for production cross-chain decisions, add pinned official consensus-spec light-client vectors across each supported fork and independent-client differential tests, then obtain an external protocol review.
