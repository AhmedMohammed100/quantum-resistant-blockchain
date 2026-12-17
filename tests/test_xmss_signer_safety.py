from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import multiprocessing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


from qr_blockchain.crypto import get_signature_verifier
from qr_blockchain.signer import LocalWalletSigner


def _sign_from_process(db_path: str, address: str, barrier, results) -> None:
    """Exercise SQLite reservations from an independent signer process."""
    signer = LocalWalletSigner(
        label="xmss-safety-test",
        signature_provider="xmss_merkle_lamport_v1",
        state_db_path=Path(db_path),
        custody_mode="auto",
        custody_scope="current_user",
        reservation_ttl_seconds=60,
    )
    barrier.wait(timeout=30)
    try:
        result = signer.sign_for_address(address, b"multiprocess lifecycle message")
        results.put(("signed", int(result.signature["leaf_index"])))
    except ValueError as error:
        results.put(("rejected", str(error)))
    except Exception as error:
        results.put(("error", repr(error)))


class XMSSSignerSafetyTests(unittest.TestCase):
    def make_signer(self, db_path: Path) -> LocalWalletSigner:
        return LocalWalletSigner(
            label="xmss-safety-test",
            signature_provider="xmss_merkle_lamport_v1",
            state_db_path=db_path,
            custody_mode="auto",
            custody_scope="current_user",
            reservation_ttl_seconds=60,
        )

    def test_leaf_indices_advance_across_signer_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "wallet-state.sqlite3"
            signer = self.make_signer(db_path)
            address = signer.create_address()

            first = signer.sign_for_address(address, b"first message")
            self.assertEqual(first.signature["leaf_index"], 0)

            restarted = self.make_signer(db_path)
            self.assertIn(address, restarted.addresses())
            second = restarted.sign_for_address(address, b"second message")
            self.assertEqual(second.signature["leaf_index"], 1)

            verifier = get_signature_verifier("xmss_merkle_lamport_v1")
            public_key = verifier.export_public_key(restarted._keys[address])
            self.assertTrue(verifier.verify(b"first message", first.signature, public_key))
            self.assertTrue(verifier.verify(b"second message", second.signature, public_key))

    def test_concurrent_signers_never_return_the_same_leaf(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "wallet-state.sqlite3"
            initial = self.make_signer(db_path)
            address = initial.create_address()
            signers = [self.make_signer(db_path), self.make_signer(db_path)]

            def sign_once(pair: tuple[int, LocalWalletSigner]):
                index, signer = pair
                try:
                    result = signer.sign_for_address(address, f"concurrent-{index}".encode())
                    return result.signature["leaf_index"]
                except ValueError:
                    # A live reservation may reject a simultaneous request. Rejection is safe;
                    # successful operations must still never reuse an index.
                    return None

            with ThreadPoolExecutor(max_workers=2) as executor:
                leaf_indices = list(executor.map(sign_once, enumerate(signers)))

            successful = [index for index in leaf_indices if index is not None]
            self.assertGreaterEqual(len(successful), 1)
            self.assertEqual(len(successful), len(set(successful)))

    def test_reservations_are_safe_across_signer_processes(self) -> None:
        # Spawn exercises independent SQLite connections and process-local locks on
        # Windows, macOS, and Linux rather than inheriting a connection via fork.
        context = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "wallet-state.sqlite3"
            initial = self.make_signer(db_path)
            address = initial.create_address()
            barrier = context.Barrier(2)
            results = context.Queue()
            processes = [
                context.Process(target=_sign_from_process, args=(str(db_path), address, barrier, results))
                for _ in range(2)
            ]
            try:
                for process in processes:
                    process.start()
                for process in processes:
                    process.join(timeout=45)
                    self.assertFalse(process.is_alive(), "signer process did not finish")
                    self.assertEqual(process.exitcode, 0)
                outcomes = [results.get(timeout=5) for _ in processes]
            finally:
                for process in processes:
                    if process.is_alive():
                        process.terminate()
                    process.join(timeout=5)
                results.close()
                results.join_thread()

            self.assertNotIn("error", [status for status, _ in outcomes], outcomes)
            successful = [value for status, value in outcomes if status == "signed"]
            self.assertGreaterEqual(len(successful), 1, outcomes)
            self.assertEqual(len(successful), len(set(successful)), outcomes)
            self.assertEqual(
                [status for status, _ in outcomes].count("signed")
                + [status for status, _ in outcomes].count("rejected"),
                2,
                outcomes,
            )

            # Reopen the store after both processes exit and prove that its durable
            # state resumes beyond every leaf that was actually signed.
            restored = self.make_signer(db_path)
            next_signature = restored.sign_for_address(address, b"post-process restart")
            self.assertGreater(next_signature.signature["leaf_index"], max(successful))

    def test_failed_stateful_signing_requires_recovery_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "wallet-state.sqlite3"
            signer = self.make_signer(db_path)
            address = signer.create_address()

            with patch.object(signer.provider, "sign_with_reservation", side_effect=RuntimeError("injected signer failure")):
                with self.assertRaisesRegex(RuntimeError, "injected signer failure"):
                    signer.sign_for_address(address, b"must not reuse")

            restored = self.make_signer(db_path)
            status = restored._state_store.wallet_key_statuses(label="xmss-safety-test")
            self.assertTrue(status[0]["requires_recovery"])
            with self.assertRaisesRegex(ValueError, "interrupted signing reservation"):
                restored.sign_for_address(address, b"blocked until operator action")

            # The reserved XMSS leaf remains ambiguous after a failed attempt, so
            # acknowledging recovery cannot make that state reusable.
            with self.assertRaisesRegex(ValueError, "ambiguous; retire this key"):
                restored._state_store.recover_wallet_key(
                    "xmss-safety-test",
                    address,
                    "xmss_merkle_lamport_v1",
                    note="regression test confirms ambiguous XMSS state is not reusable",
                )


if __name__ == "__main__":
    unittest.main()
