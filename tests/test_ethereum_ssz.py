import hashlib
import unittest

from qr_blockchain.ethereum_ssz import verify_ssz_merkle_branch


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(left + right).digest()


class SszBranchTests(unittest.TestCase):
    def setUp(self):
        self.leaves = [bytes([n]) * 32 for n in range(1, 5)]
        self.left = node(self.leaves[0], self.leaves[1])
        self.right = node(self.leaves[2], self.leaves[3])
        self.root = node(self.left, self.right)

    def test_valid_branch_for_leaf_index_two(self):
        self.assertTrue(verify_ssz_merkle_branch(
            leaf_root=self.leaves[2], branch=[self.leaves[3], self.left],
            generalized_index=6, expected_root=self.root))

    def test_rejects_modified_sibling(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_ssz_merkle_branch(leaf_root=self.leaves[2],
                branch=[bytes(32), self.left], generalized_index=6,
                expected_root=self.root)

    def test_rejects_wrong_branch_depth(self):
        with self.assertRaisesRegex(ValueError, "branch length"):
            verify_ssz_merkle_branch(leaf_root=self.leaves[2], branch=[self.left],
                generalized_index=6, expected_root=self.root)

    def test_rejects_bad_root_width_and_boolean_index(self):
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            verify_ssz_merkle_branch(leaf_root=b"x", branch=[], generalized_index=2,
                expected_root=self.root)
        with self.assertRaisesRegex(ValueError, "generalized_index"):
            verify_ssz_merkle_branch(leaf_root=self.leaves[0], branch=[self.leaves[1]],
                generalized_index=True, expected_root=self.root)


if __name__ == "__main__":
    unittest.main()
