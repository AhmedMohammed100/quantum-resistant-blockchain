from __future__ import annotations

from unittest import TestCase
from unittest.mock import patch

from qr_blockchain.crypto import get_signature_provider
from qr_blockchain.models import Transaction, TxInput, TxOutput
from qr_blockchain.verification import verify_transaction_inputs


class TransactionInputVerificationTests(TestCase):
    def make_two_input_transaction(self, *, tamper_input: int | None = None):
        provider = get_signature_provider("hash_lamport_v1")
        keypairs = [provider.generate_keypair(), provider.generate_keypair()]
        public_keys = [provider.export_public_key(keypair) for keypair in keypairs]
        outpoints = [("1" * 64, 0), ("2" * 64, 1)]
        transaction = Transaction(
            inputs=[
                TxInput(prev_tx_id=tx_id, output_index=output_index)
                for tx_id, output_index in outpoints
            ],
            outputs=[TxOutput(recipient="qbc-recipient", amount=19)],
            chain_id="single-core-verification-test",
            signature_scheme=provider.metadata.scheme_id,
            timestamp=1.0,
            fee=1,
        )
        signing_payload = transaction.signing_payload()
        utxo_view = {}
        for index, (keypair, public_key, outpoint) in enumerate(zip(keypairs, public_keys, outpoints)):
            address = provider.address_from_public_key(public_key)
            _, signature = provider.sign(keypair, signing_payload)
            if index == tamper_input:
                signature[0] = "0" * len(signature[0])
            transaction.inputs[index].public_key = public_key
            transaction.inputs[index].signature = signature
            utxo_view[outpoint] = TxOutput(recipient=address, amount=10)
        return transaction, utxo_view

    def test_single_core_verifies_every_input_signature(self) -> None:
        transaction, utxo_view = self.make_two_input_transaction()

        with patch("qr_blockchain.verification.os.cpu_count", return_value=1):
            result = verify_transaction_inputs(transaction, utxo_view)

        self.assertTrue(result.verified, result.failure)
        self.assertEqual(result.checked_inputs, 2)
        self.assertEqual(result.worker_count, 1)
        self.assertEqual(result.mode, "single")

    def test_single_core_rejects_invalid_signature_on_second_input(self) -> None:
        transaction, utxo_view = self.make_two_input_transaction(tamper_input=1)

        with patch("qr_blockchain.verification.os.cpu_count", return_value=1):
            result = verify_transaction_inputs(transaction, utxo_view)

        self.assertFalse(result.verified)
        self.assertEqual(result.checked_inputs, 2)
        self.assertEqual(result.worker_count, 1)
        self.assertEqual(result.mode, "single")
        self.assertIn("input 1", result.failure)

    def test_explicit_single_worker_verifies_every_input(self) -> None:
        transaction, utxo_view = self.make_two_input_transaction(tamper_input=1)

        result = verify_transaction_inputs(transaction, utxo_view, max_workers=1)

        self.assertFalse(result.verified)
        self.assertEqual(result.checked_inputs, 2)
        self.assertIn("input 1", result.failure)
