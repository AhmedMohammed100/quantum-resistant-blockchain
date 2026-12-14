from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from qr_blockchain.chain_verifier import verify_chain, verify_competing_chains
from qr_blockchain.chain_state import project_block_utxos, state_root_after_block, utxo_state_root
from qr_blockchain.config import NodeConfig
from qr_blockchain.migration import (
    build_demo_classical_claim_address,
    build_demo_classical_claim_proof,
    build_demo_classical_claim_public_key,
    classical_claim_message_bytes,
)
from qr_blockchain.models import Transaction, TxOutput
from qr_blockchain.service import NodeService
from qr_blockchain.signer import Wallet


class IndependentChainVerifierTests(unittest.TestCase):
    def _chain(self):
        temporary_root = tempfile.TemporaryDirectory(prefix="qbc-independent-verifier-")
        self.addCleanup(temporary_root.cleanup)
        root = Path(temporary_root.name)
        service = NodeService(
            NodeConfig(
                db_path=root / "chain.db",
                wallet_state_db_path=root / "wallet.db",
                difficulty=1,
                mining_reward=10,
                chain_id="qbc-independent-verifier-test",
                deployment_mode="test",
                state_root_activation_height=0,
            )
        )
        sender = Wallet("verifier-sender")
        sender_address = sender.create_address()
        service.create_genesis_block({sender_address: 1_000})
        spend = sender.create_transaction(service, "verifier-recipient", amount=999, fee=1)
        service.submit_transaction(spend)
        service.mine_pending_transactions("verifier-miner")
        service.mine_pending_transactions("verifier-miner")
        blocks = service.store.path_to_root(service.store.best_head_hash())
        return service, blocks

    def test_replays_node_chain_without_using_node_block_acceptance(self) -> None:
        service, blocks = self._chain()
        report = verify_chain(
            blocks,
            chain_id=service.config.chain_id,
            subsidy_at_height=service.currency_policy().subsidy_at_height,
            difficulty=service.config.difficulty,
            state_root_activation_height=service.config.state_root_activation_height,
            max_money=service.config.max_money,
        )

        self.assertTrue(report["valid"], report)
        self.assertEqual(report["blocks_checked"], 3)
        self.assertEqual(report["height"], 2)
        self.assertIn("UTXO conservation", " ".join(report["checks"]))
        self.assertTrue(report["limitations"])

        accounting = service.supply_snapshot()
        self.assertTrue(report["supply_reconciles"])
        self.assertTrue(report["issuance_categories_reconcile"])
        self.assertEqual(report["category_issued_supply"], report["issued_supply"])
        self.assertEqual(report["genesis_supply"], accounting["genesis_supply"])
        self.assertEqual(report["subsidy_issued"], accounting["subsidy_issued"])
        self.assertEqual(report["migration_minted"], accounting["migration_minted"])
        self.assertEqual(report["issued_supply"], accounting["theoretical_supply"])
        self.assertEqual(report["utxo_supply"], accounting["utxo_supply"])
        self.assertEqual(report["transaction_fees"], accounting["transaction_fees"])
        self.assertEqual(report["fees_paid_to_miners"], accounting["fees_paid_to_miners"])
        self.assertEqual(report["fees_burned"], accounting["fees_burned"])
        self.assertEqual(report["genesis_supply"], 1_000)
        self.assertEqual(report["subsidy_issued"], 20)
        self.assertEqual(report["issued_supply"], 1_020)
        self.assertEqual(report["category_issued_supply"], 1_020)
        self.assertEqual(report["utxo_supply"], 1_020)

    def test_independent_supply_replay_reconciles_migration_and_fee_accounting(self) -> None:
        service, _ = self._chain()
        public_key = build_demo_classical_claim_public_key("independent-supply-migration")
        classical_address = build_demo_classical_claim_address(public_key)
        service.seed_migration_source(
            classical_address=classical_address,
            provider_id="classical_claim_demo_v1",
            source_network="legacy-test-ledger",
            amount=25,
            snapshot_ref="independent-supply-snapshot",
        )
        destination = Wallet("supply-destination").create_address()
        claim = Transaction(
            inputs=[],
            outputs=[TxOutput(recipient=destination, amount=25)],
            kind="migration_claim",
            chain_id=service.config.chain_id,
            signature_scheme="classical_claim_demo_v1",
            metadata={
                "classical_address": classical_address,
                "classical_provider_id": "classical_claim_demo_v1",
                "source_network": "legacy-test-ledger",
                "snapshot_ref": "independent-supply-snapshot",
                "classical_public_key": public_key,
            },
        )
        claim.metadata["classical_signature"] = build_demo_classical_claim_proof(
            public_key,
            classical_claim_message_bytes(claim.migration_claim_payload()),
        )
        claim.finalize()
        service.submit_transaction(claim)
        service.mine_pending_transactions("verifier-miner")

        blocks = service.store.path_to_root(service.store.best_head_hash())
        report = verify_chain(
            blocks,
            chain_id=service.config.chain_id,
            subsidy_at_height=lambda height: 10 if 1 <= height <= 3 else 0,
            difficulty=service.config.difficulty,
            state_root_activation_height=service.config.state_root_activation_height,
            max_money=service.config.max_money,
            genesis_supply_cap=service.config.genesis_supply_cap,
            emission_supply_cap=service.config.emission_supply_cap,
            migration_supply_cap=service.config.migration_pool_cap,
        )
        accounting = service.supply_snapshot()

        self.assertTrue(report["valid"], report)
        self.assertTrue(report["supply_reconciles"], report)
        self.assertEqual(report["genesis_supply"], 1_000)
        self.assertEqual(report["subsidy_issued"], 30)
        self.assertEqual(report["migration_minted"], 25)
        self.assertEqual(report["category_issued_supply"], 1_055)
        self.assertEqual(report["transaction_fees"], 1)
        self.assertEqual(report["fees_paid_to_miners"], 1)
        self.assertEqual(report["fees_burned"], 0)
        self.assertEqual(report["issued_supply"], 1_055)
        self.assertEqual(report["utxo_supply"], 1_055)
        self.assertEqual(report["issued_supply"], accounting["theoretical_supply"])
        self.assertEqual(report["utxo_supply"], accounting["utxo_supply"])
        self.assertLessEqual(report["issued_supply"], accounting["max_money"])

    def test_rejects_parent_link_tampering_after_block_is_reminted(self) -> None:
        service, blocks = self._chain()
        tampered = copy.deepcopy(blocks)
        tampered[2].previous_hash = "f" * 64
        tampered[2].mine()

        report = verify_chain(
            tampered,
            chain_id=service.config.chain_id,
            subsidy_at_height=service.currency_policy().subsidy_at_height,
            difficulty=service.config.difficulty,
            state_root_activation_height=service.config.state_root_activation_height,
        )

        self.assertFalse(report["valid"])
        self.assertIn("parent link", str(report["error"]))

    def test_rejects_state_root_mismatch_even_when_block_hash_is_remined(self) -> None:
        service, blocks = self._chain()
        tampered = copy.deepcopy(blocks)
        tampered[1].state_root = "f" * 64
        tampered[1].mine()

        report = verify_chain(
            tampered,
            chain_id=service.config.chain_id,
            subsidy_at_height=service.currency_policy().subsidy_at_height,
            difficulty=service.config.difficulty,
            state_root_activation_height=service.config.state_root_activation_height,
        )

        self.assertFalse(report["valid"])
        self.assertIn("State root mismatch", str(report["error"]))

    def test_extracted_chain_state_functions_match_service_compatibility_methods(self) -> None:
        service, blocks = self._chain()
        parent = service.store.utxos_for_head(blocks[0].block_hash)
        projected = project_block_utxos(parent, blocks[1])
        self.assertEqual(state_root_after_block(parent, blocks[1]), service._state_root_after_block(parent, blocks[1]))
        self.assertEqual(utxo_state_root(projected), service.state_root_for_utxos(projected))
        self.assertEqual(projected, service._state_root_utxos(parent, blocks[1]))


    def test_competing_chains_select_cumulative_work_then_head_hash(self) -> None:
        services = []
        branches = {}
        for miner_name in ("fork-miner-a", "fork-miner-b"):
            temporary_root = tempfile.TemporaryDirectory(prefix="qbc-fork-verifier-")
            self.addCleanup(temporary_root.cleanup)
            root = Path(temporary_root.name)
            service = NodeService(
                NodeConfig(
                    db_path=root / "chain.db",
                    wallet_state_db_path=root / "wallet.db",
                    difficulty=1,
                    mining_reward=10,
                    chain_id="qbc-fork-verifier-test",
                    deployment_mode="test",
                    state_root_activation_height=0,
                )
            )
            service.create_genesis_block({"common-bootstrap": 1_000})
            service.mine_pending_transactions(miner_name)
            branches[miner_name] = service.store.path_to_root(service.store.best_head_hash())
            services.append(service)

        report = verify_competing_chains(
            branches,
            chain_id=services[0].config.chain_id,
            subsidy_at_height=services[0].currency_policy().subsidy_at_height,
            difficulty=services[0].config.difficulty,
            state_root_activation_height=services[0].config.state_root_activation_height,
            max_money=services[0].config.max_money,
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["valid_candidate_count"], 2)
        ranked = sorted(
            (candidate["cumulative_work"], candidate["best_head_hash"], name)
            for name, candidate in report["candidates"].items()
        )
        self.assertEqual(report["best_candidate"], ranked[-1][2])
        self.assertEqual(report["best_head_hash"], ranked[-1][1])

    def test_competing_chain_report_rejects_invalid_candidate_and_keeps_valid_choice(self) -> None:
        service, blocks = self._chain()
        invalid = copy.deepcopy(blocks)
        invalid[1].previous_hash = "f" * 64
        invalid[1].mine()
        report = verify_competing_chains(
            {"valid": blocks, "invalid": invalid},
            chain_id=service.config.chain_id,
            subsidy_at_height=service.currency_policy().subsidy_at_height,
            difficulty=service.config.difficulty,
            state_root_activation_height=service.config.state_root_activation_height,
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["best_candidate"], "valid")
        self.assertEqual(report["rejected_candidates"], ["invalid"])


if __name__ == "__main__":
    unittest.main()

