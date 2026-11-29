from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
import json
from pathlib import Path
import unittest

from scripts.verify_bitcoin_utxo_evidence import verify_evidence


FIXTURE = Path(__file__).parent / "fixtures" / "bitcoin-utxo-evidence-v1.json"


def load_fixture() -> dict[str, object]:
    with FIXTURE.open("r", encoding="utf-8") as source:
        return json.load(source, parse_float=Decimal)


class BitcoinUtxoEvidenceTests(unittest.TestCase):
    def test_paired_snapshot_and_later_anchor_observations_verify(self) -> None:
        result = verify_evidence(load_fixture())
        self.assertTrue(result["valid"])
        self.assertEqual(result["operator_count"], 2)
        self.assertEqual(result["utxo_count"], 1)
        self.assertEqual(result["total_satoshis"], 100_000)
        self.assertEqual(result["minimum_observed_anchor_confirmations"], 8)
        self.assertEqual(len(result["evidence_hash"]), 64)

    def test_evidence_hash_is_independent_of_operator_order(self) -> None:
        payload = load_fixture()
        reordered = deepcopy(payload)
        reordered["operators"].reverse()
        self.assertEqual(verify_evidence(payload)["evidence_hash"], verify_evidence(reordered)["evidence_hash"])

    def test_rejects_unsuccessful_scan(self) -> None:
        payload = load_fixture()
        payload["operators"][1]["scantxoutset"]["success"] = False
        with self.assertRaisesRegex(ValueError, "successful scan"):
            verify_evidence(payload)

    def test_rejects_disagreement_between_operator_utxo_sets(self) -> None:
        payload = load_fixture()
        payload["operators"][1]["scantxoutset"]["unspents"][0]["txid"] = "22" * 32
        with self.assertRaisesRegex(ValueError, "same normalized UTXO set"):
            verify_evidence(payload)

    def test_rejects_anchor_without_minimum_later_confirmations(self) -> None:
        payload = load_fixture()
        finality = payload["operators"][0]["finality_observation"]
        finality["tip_height"] = 104
        finality["getblockheader"]["confirmations"] = 5
        with self.assertRaisesRegex(ValueError, "required confirmation depth"):
            verify_evidence(payload)

    def test_rejects_amounts_with_sub_satoshi_precision(self) -> None:
        payload = load_fixture()
        payload["operators"][0]["scantxoutset"]["unspents"][0]["amount"] = Decimal("0.000000001")
        with self.assertRaisesRegex(ValueError, "below one satoshi"):
            verify_evidence(payload)


if __name__ == "__main__":
    unittest.main()

