from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import time
import unittest

from qr_blockchain import NodeConfig, NodeService, Wallet
from qr_blockchain.models import Transaction, TxInput, TxOutput
from qr_blockchain.verification import verify_transaction_inputs


class Phase1TransactionInputBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._temp.cleanup()

    def make_service(self, name: str = "input-boundaries") -> NodeService:
        root = Path(self._temp.name)
        return NodeService(
            NodeConfig(
                db_path=root / f"{name}.db",
                wallet_state_db_path=root / f"{name}-wallet.db",
                difficulty=1,
                mining_reward=10,
                min_transaction_fee=1,
                node_id=f"node-{name}",
                advertised_url=f"http://{name}:8080",
            )
        )

    def test_inputless_ordinary_transfer_is_rejected_at_admission(self) -> None:
        service = self.make_service()
        transaction = Transaction(
            inputs=[],
            outputs=[TxOutput(recipient="attacker", amount=1)],
            chain_id=service.config.chain_id,
            signature_scheme=service.config.default_signature_provider,
            timestamp=time.time(),
            fee=1,
        )
        transaction.finalize()

        with self.assertRaisesRegex(ValueError, "at least one input"):
            service.submit_transaction(transaction)
        self.assertEqual(service.store.pending_transaction_count(), 0)

    def test_duplicate_outpoint_within_one_transaction_is_rejected(self) -> None:
        service = self.make_service("duplicate-input")
        alice = Wallet("Duplicate Input Alice")
        service.create_genesis_block({alice.create_address(): 20})
        transaction = alice.create_transaction(service, "recipient", amount=5, fee=1)
        transaction.inputs.append(copy.deepcopy(transaction.inputs[0]))
        transaction.finalize()

        with self.assertRaisesRegex(ValueError, "same UTXO twice"):
            service.submit_transaction(transaction)
        self.assertEqual(service.store.pending_transaction_count(), 0)

    def test_confirmed_transaction_and_block_replays_are_rejected(self) -> None:
        service = self.make_service("replay")
        alice = Wallet("Replay Alice")
        miner = Wallet("Replay Miner")
        bob = Wallet("Replay Bob")
        service.create_genesis_block({alice.create_address(): 20})
        transaction = alice.create_transaction(service, bob.create_address(), amount=5, fee=1)
        service.submit_transaction(transaction)
        block = service.mine_pending_transactions(miner.create_address())

        with self.assertRaisesRegex(ValueError, "Unknown UTXO reference"):
            service.submit_transaction(transaction)
        with self.assertRaisesRegex(ValueError, "already stored"):
            service.import_block(block)

    def test_transaction_parser_rejects_malformed_input_shapes_and_indexes(self) -> None:
        base = {
            "outputs": [{"recipient": "recipient", "amount": 1}],
            "chain_id": "qr-chain-devnet",
            "signature_scheme": "hash_lamport_v1",
            "timestamp": 1.0,
        }
        malformed_cases = (
            ({"inputs": "not-an-array"}, "inputs must be an array"),
            ({"inputs": ["not-an-object"]}, "input must be an object"),
            ({"inputs": [{"prev_tx_id": "tx-a", "output_index": True}]}, "output_index"),
            ({"inputs": [{"prev_tx_id": "tx-a", "output_index": 1.5}]}, "output_index"),
            ({"inputs": [{"prev_tx_id": "tx-a", "output_index": -1}]}, "output_index"),
            ({"inputs": [{"prev_tx_id": [], "output_index": 0}]}, "prev_tx_id"),
        )
        for fields, expected_error in malformed_cases:
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ValueError, expected_error):
                    Transaction.from_dict({**base, **fields})

    def test_direct_verifier_rejects_malformed_outpoints_without_raising(self) -> None:
        malformed_inputs = (
            TxInput(prev_tx_id=[], output_index=0),  # type: ignore[arg-type]
            TxInput(prev_tx_id="tx-a", output_index=True),  # type: ignore[arg-type]
            TxInput(prev_tx_id="tx-a", output_index=1.5),  # type: ignore[arg-type]
        )
        for tx_input in malformed_inputs:
            with self.subTest(tx_input=tx_input):
                transaction = Transaction(
                    inputs=[tx_input],
                    outputs=[TxOutput(recipient="recipient", amount=1)],
                    signature_scheme="hash_lamport_v1",
                )
                result = verify_transaction_inputs(transaction, {})
                self.assertFalse(result.verified)
                self.assertEqual(result.mode, "precheck")
                self.assertTrue(result.failure)


if __name__ == "__main__":
    unittest.main()
