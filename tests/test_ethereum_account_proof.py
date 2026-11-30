import unittest

import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie

from qr_blockchain.ethereum_account_proof import verify_account_proof


class EthereumAccountProofTests(unittest.TestCase):
    def setUp(self):
        self.address = bytes.fromhex("ab" * 20)
        self.balance = 123456789
        self.nonce = 7
        self.storage_root = bytes.fromhex("11" * 32)
        self.code_hash = bytes.fromhex("22" * 32)
        account = [b"\x07", self.balance.to_bytes(4, "big"), self.storage_root, self.code_hash]
        self.trie = HexaryTrie(db={})
        self.key = keccak(self.address)
        self.trie[self.key] = rlp.encode(account)
        self.proof = [rlp.encode(node) for node in self.trie.get_proof(self.key)]

    def verify(self, **overrides):
        values = dict(state_root=self.trie.root_hash, address=self.address,
            account_proof=self.proof, balance=self.balance, nonce=self.nonce,
            storage_root=self.storage_root, code_hash=self.code_hash)
        values.update(overrides)
        return verify_account_proof(**values)

    def test_generated_account_proof_verifies(self):
        self.assertTrue(self.verify())

    def test_tampered_state_root_rejected(self):
        with self.assertRaisesRegex(ValueError, "does not verify"):
            self.verify(state_root=bytes.fromhex("33" * 32))

    def test_wrong_balance_rejected(self):
        with self.assertRaisesRegex(ValueError, "fields do not match"):
            self.verify(balance=self.balance + 1)

    def test_wrong_address_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-inclusion"):
            self.verify(address=bytes.fromhex("ac" * 20))

    def test_empty_and_malformed_proofs_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-empty"):
            self.verify(account_proof=[])
        with self.assertRaisesRegex(ValueError, "does not verify"):
            self.verify(account_proof=[b"bad node"])

    def test_invalid_field_width_rejected(self):
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            self.verify(code_hash=b"short")


if __name__ == "__main__":
    unittest.main()
