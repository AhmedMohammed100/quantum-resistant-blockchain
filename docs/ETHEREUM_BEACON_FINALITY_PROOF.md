# Ethereum Beacon Finality Proof: SSZ Branch Primitive

This stage adds a standalone verifier for an SSZ SHA-256 Merkle branch. Given a 32-byte leaf root, a branch, a generalized index, and an expected root, it checks inclusion using the SSZ generalized-index direction rules.

Run the focused regression tests:

```sh
python -m unittest tests.test_ethereum_ssz -v
```

## Security boundary

This primitive proves only inclusion under the supplied root. It does not prove the root belongs to a Beacon Chain state, validate a light-client bootstrap, verify sync-committee BLS signatures, transition committee periods, process finality updates, or bind an execution payload header to an authenticated finalized beacon header. No migration decision may treat this result as Ethereum finality evidence.

The full next-stage gate remains an interoperable, fork-aware Ethereum light client initialized from an operator-reviewed weak-subjectivity checkpoint and validated against consensus-spec light-client vectors. Consensus changes are not part of this helper.
