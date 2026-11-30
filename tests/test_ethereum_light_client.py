import hashlib
import unittest
from unittest.mock import patch

from py_ecc.bls import G2ProofOfPossession

from qr_blockchain.ethereum_light_client import (
    Fork, LightClientConfig, LightClientStore, _committee_root, _container_root,
    _header_root, _uint_root, _validate_execution_header,
    verify_sync_committee_signature,
)


def branch_for(leaf, gindex):
    branch = [hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(gindex.bit_length() - 1)]
    value, index = leaf, gindex
    for sibling in branch:
        value = hashlib.sha256(sibling + value if index & 1 else value + sibling).digest()
        index >>= 1
    return branch, value


class EthereumLightClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret_keys = [11, 22]
        cls.pubkeys = [G2ProofOfPossession.SkToPk(sk) for sk in cls.secret_keys]
        cls.pubkeys += [bytes([i % 251]) * 48 for i in range(510)]
        cls.committee = {"pubkeys": cls.pubkeys, "aggregate_pubkey": cls.pubkeys[0]}
        cls.config = LightClientConfig(
            genesis_time=0, genesis_validators_root=bytes([7]) * 32, slots_per_epoch=32,
            forks=[Fork(0, bytes.fromhex("01000000"), "altair"),
                   Fork(10, bytes.fromhex("05000000"), "electra")],
        )

    def test_fork_schedule_selects_electra_state_gindices(self):
        self.assertEqual(self.config.gindices_at_slot(319), (105, 54, 55))
        self.assertEqual(self.config.gindices_at_slot(320), (169, 86, 87))

    def test_fulu_uses_electra_light_client_state_gindices(self):
        config = LightClientConfig(genesis_time=0, genesis_validators_root=bytes(32),
            slots_per_epoch=32, forks=[Fork(0, bytes(4), "altair"), Fork(10, bytes(4), "fulu")])
        self.assertEqual(config.gindices_at_slot(320), (169, 86, 87))

    def test_fast_aggregate_signature_accepts_selected_committee_members(self):
        message = bytes([0x42]) * 32
        bits = bytes([3]) + bytes(63)
        sigs = [G2ProofOfPossession.Sign(sk, message) for sk in self.secret_keys]
        signature = G2ProofOfPossession.Aggregate(sigs)
        self.assertEqual(verify_sync_committee_signature(
            committee=self.committee, bits=bits, signature=signature, message=message), 2)

    def test_bad_aggregate_signature_is_rejected(self):
        message = bytes([0x42]) * 32
        bits = bytes([3]) + bytes(63)
        signature = G2ProofOfPossession.Sign(self.secret_keys[0], message)
        with self.assertRaisesRegex(ValueError, "invalid sync committee"):
            verify_sync_committee_signature(committee=self.committee, bits=bits,
                                            signature=signature, message=message)

    def test_bootstrap_and_finalized_update_advance_state_only_after_signature(self):
        initial = {"slot": 32, "proposer_index": 1, "parent_root": bytes(32),
                   "state_root": bytes([3]) * 32, "body_root": bytes([4]) * 32}
        committee_branch, state_root = branch_for(_committee_root(self.committee), 54)
        initial["state_root"] = state_root
        bootstrap = {"header": {"beacon": initial}, "current_sync_committee": self.committee,
                     "current_sync_committee_branch": committee_branch}
        store = LightClientStore.initialize(config=self.config, trusted_block_root=_header_root(initial), bootstrap=bootstrap)

        attested = {"slot": 50, "proposer_index": 2, "parent_root": bytes([5]) * 32,
                    "state_root": bytes(32), "body_root": bytes([6]) * 32}
        finalized = {"slot": 48, "proposer_index": 3, "parent_root": bytes([8]) * 32,
                     "state_root": bytes([9]) * 32, "body_root": bytes([10]) * 32}
        finality_branch, attested_state_root = branch_for(_header_root(finalized), 105)
        attested["state_root"] = attested_state_root
        signing_root = self.config.signing_root(attested, 51)
        participant_bits = bytearray(64)
        for index in range(342):
            participant_bits[index // 8] |= 1 << (index % 8)
        update = {"attested_header": {"beacon": attested}, "finalized_header": {"beacon": finalized},
                  "next_sync_committee": None, "next_sync_committee_branch": [bytes(32)] * 5,
                  "finality_branch": finality_branch,
                  "sync_aggregate": {"sync_committee_bits": bytes(participant_bits),
                                     "sync_committee_signature": bytes(96)},
                  "signature_slot": 51}
        with patch("py_ecc.bls.G2ProofOfPossession.FastAggregateVerify", return_value=True):
            store.process_update(update, current_slot=60)
        self.assertEqual(store.finalized_header["slot"], 48)
        self.assertEqual(store.optimistic_header["slot"], 50)

    def test_invalid_signature_does_not_mutate_store(self):
        header = {"slot": 32, "proposer_index": 1, "parent_root": bytes(32),
                  "state_root": bytes([3]) * 32, "body_root": bytes([4]) * 32}
        committee_branch, header["state_root"] = branch_for(_committee_root(self.committee), 54)
        store = LightClientStore.initialize(config=self.config, trusted_block_root=_header_root(header),
            bootstrap={"header": {"beacon": header}, "current_sync_committee": self.committee,
                       "current_sync_committee_branch": committee_branch})
        before = store.finalized_header
        with self.assertRaises((ValueError, AssertionError)):
            store.process_update({}, current_slot=60)
        self.assertIs(store.finalized_header, before)

    def test_deneb_execution_payload_header_is_bound_to_beacon_body_root(self):
        config = LightClientConfig(genesis_time=0, genesis_validators_root=bytes(32),
            slots_per_epoch=32, forks=[Fork(0, bytes(4), "altair"), Fork(1, bytes(4), "deneb")])
        payload = {"parent_hash": bytes([1]) * 32, "fee_recipient": bytes([2]) * 20,
            "state_root": bytes([3]) * 32, "receipts_root": bytes([4]) * 32,
            "logs_bloom": bytes([5]) * 256, "prev_randao": bytes([6]) * 32,
            "block_number": 123, "gas_limit": 30_000_000, "gas_used": 1_000_000,
            "timestamp": 1_700_000_000, "extra_data": b"qbc-test",
            "base_fee_per_gas": 7, "block_hash": bytes([8]) * 32,
            "transactions_root": bytes([9]) * 32, "withdrawals_root": bytes([10]) * 32,
            "blob_gas_used": 0, "excess_blob_gas": 0}
        extra = payload["extra_data"]
        extra_root = _container_root([extra.ljust(32, b"\0"), _uint_root(len(extra))])
        fields = [payload["parent_hash"], payload["fee_recipient"] + bytes(12),
            payload["state_root"], payload["receipts_root"],
            _container_root([payload["logs_bloom"][i:i + 32] for i in range(0, 256, 32)]),
            payload["prev_randao"], _uint_root(payload["block_number"]), _uint_root(payload["gas_limit"]),
            _uint_root(payload["gas_used"]), _uint_root(payload["timestamp"]), extra_root,
            _uint_root(payload["base_fee_per_gas"], 256), payload["block_hash"],
            payload["transactions_root"], payload["withdrawals_root"],
            _uint_root(payload["blob_gas_used"]), _uint_root(payload["excess_blob_gas"])]
        execution_root = _container_root(fields)
        branch, body_root = branch_for(execution_root, 25)
        beacon = {"slot": 32, "proposer_index": 1, "parent_root": bytes(32),
                  "state_root": bytes([11]) * 32, "body_root": body_root}
        light_header = {"beacon": beacon, "execution": payload, "execution_branch": branch}
        _validate_execution_header(config, light_header, beacon)
        corrupted = dict(payload, block_hash=bytes([12]) * 32)
        with self.assertRaisesRegex(ValueError, "does not match"):
            _validate_execution_header(config, dict(light_header, execution=corrupted), beacon)


if __name__ == "__main__":
    unittest.main()
