#!/usr/bin/env python3
"""Verify paired Bitcoin Core UTXO scan captures and later anchor observations."""

from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
SATOSHIS = Decimal(100_000_000)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _obj_hash(value: Any) -> str:
    return _sha256(_canonical(value).encode("utf-8"))


def _integer(value: Any, field: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{field} must be an integer >= {minimum}")
    return value


def _hash(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX_256.fullmatch(value):
        raise ValueError(f"{field} must be 64 lowercase hexadecimal characters")
    return value


def _satoshis(value: Any, field: str) -> int:
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError) as error:
        raise ValueError(f"{field} must be an exact BTC amount") from error
    if not amount.is_finite() or amount <= 0:
        raise ValueError(f"{field} must be a positive finite BTC amount")
    sats = amount * SATOSHIS
    if sats != sats.to_integral_value():
        raise ValueError(f"{field} has precision below one satoshi")
    return int(sats)


def _normalize_scan(operator: dict[str, Any], minimum_utxo_confirmations: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    operator_id = operator.get("operator_id")
    if not isinstance(operator_id, str) or not operator_id.strip():
        raise ValueError("operator_id must be a non-empty string")
    if operator.get("chain") != "main":
        raise ValueError(f"{operator_id}: chain must be Bitcoin mainnet ('main')")

    scan = operator.get("scantxoutset")
    if not isinstance(scan, dict) or scan.get("success") is not True:
        raise ValueError(f"{operator_id}: scantxoutset must be a completed successful scan")
    height = _integer(scan.get("height"), f"{operator_id}.scantxoutset.height")
    bestblock = _hash(scan.get("bestblock"), f"{operator_id}.scantxoutset.bestblock")
    if operator.get("getblockhash_at_scan_height") != bestblock:
        raise ValueError(f"{operator_id}: getblockhash at scan height does not match scantxoutset bestblock")
    capture_header = operator.get("getblockheader_at_scan")
    if not isinstance(capture_header, dict):
        raise ValueError(f"{operator_id}: getblockheader_at_scan is required")
    capture_tip = _integer(operator.get("tip_height_at_scan_capture"), f"{operator_id}.tip_height_at_scan_capture")
    capture_confirmations = _integer(capture_header.get("confirmations"), f"{operator_id}.getblockheader_at_scan.confirmations", 1)
    if capture_header.get("hash") != bestblock or capture_header.get("height") != height:
        raise ValueError(f"{operator_id}: capture header does not match the scan anchor")
    if capture_confirmations != capture_tip - height + 1:
        raise ValueError(f"{operator_id}: capture header depth does not match the captured chain tip")

    outputs = scan.get("unspents")
    if not isinstance(outputs, list):
        raise ValueError(f"{operator_id}: scantxoutset.unspents must be an array")
    normalized: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for index, output in enumerate(outputs):
        field = f"{operator_id}.unspents[{index}]"
        if not isinstance(output, dict):
            raise ValueError(f"{field} must be an object")
        txid = _hash(output.get("txid"), f"{field}.txid")
        vout = _integer(output.get("vout"), f"{field}.vout")
        outpoint = (txid, vout)
        if outpoint in seen:
            raise ValueError(f"{operator_id}: duplicate UTXO outpoint {txid}:{vout}")
        seen.add(outpoint)
        script = output.get("scriptPubKey")
        descriptor = output.get("desc")
        if not isinstance(script, str) or not _HEX.fullmatch(script):
            raise ValueError(f"{field}.scriptPubKey must be non-empty hexadecimal")
        if not isinstance(descriptor, str) or not descriptor or "#" not in descriptor:
            raise ValueError(f"{field}.desc must include the specialized checksummed descriptor")
        out_height = _integer(output.get("height"), f"{field}.height", minimum=1)
        confirmations = _integer(output.get("confirmations"), f"{field}.confirmations", minimum=1)
        if out_height > height or confirmations != height - out_height + 1:
            raise ValueError(f"{field}: height and confirmation count do not match the scan anchor")
        if confirmations < minimum_utxo_confirmations:
            raise ValueError(f"{field}: output has fewer than the required confirmations")
        if output.get("coinbase") not in (True, False):
            raise ValueError(f"{field}.coinbase must be boolean")
        normalized.append({
            "txid": txid,
            "vout": vout,
            "script_pub_key": script.lower(),
            "descriptor": descriptor,
            "amount_satoshis": _satoshis(output.get("amount"), f"{field}.amount"),
            "height": out_height,
            "block_hash": _hash(output.get("blockhash"), f"{field}.blockhash"),
            "confirmations": confirmations,
            "coinbase": output["coinbase"],
        })
    normalized.sort(key=lambda row: (row["txid"], row["vout"]))
    total = sum(row["amount_satoshis"] for row in normalized)
    if _satoshis(scan.get("total_amount"), f"{operator_id}.scantxoutset.total_amount") != total:
        raise ValueError(f"{operator_id}: scantxoutset.total_amount does not equal the UTXO sum")
    return {"operator_id": operator_id, "height": height, "bestblock": bestblock}, normalized


def verify_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("schema_version") != 1 or payload.get("source_network") != "bitcoin-mainnet":
        raise ValueError("schema_version 1 and source_network 'bitcoin-mainnet' are required")
    minimum_utxo = _integer(payload.get("minimum_utxo_confirmations"), "minimum_utxo_confirmations", 1)
    minimum_anchor = _integer(payload.get("minimum_anchor_confirmations"), "minimum_anchor_confirmations", 2)
    operators = payload.get("operators")
    if not isinstance(operators, list) or len(operators) < 2:
        raise ValueError("at least two operator captures are required")

    captures: list[dict[str, Any]] = []
    reference_rows: list[dict[str, Any]] | None = None
    ids: set[str] = set()
    finality_rows: list[dict[str, Any]] = []
    for operator in operators:
        if not isinstance(operator, dict):
            raise ValueError("operators entries must be objects")
        capture, rows = _normalize_scan(operator, minimum_utxo)
        if capture["operator_id"] in ids:
            raise ValueError("operator_id values must be unique")
        ids.add(capture["operator_id"])
        if reference_rows is None:
            reference_rows = rows
        elif capture["height"] != captures[0]["height"] or capture["bestblock"] != captures[0]["bestblock"]:
            raise ValueError("operator scans do not share the same Bitcoin block anchor")
        elif rows != reference_rows:
            raise ValueError("operator scans do not contain the same normalized UTXO set")

        finality = operator.get("finality_observation")
        if not isinstance(finality, dict):
            raise ValueError(f"{capture['operator_id']}: finality_observation is required")
        tip_height = _integer(finality.get("tip_height"), f"{capture['operator_id']}.finality.tip_height")
        active_hash = _hash(finality.get("getblockhash_at_anchor"), f"{capture['operator_id']}.finality.getblockhash_at_anchor")
        header = finality.get("getblockheader")
        if not isinstance(header, dict):
            raise ValueError(f"{capture['operator_id']}: finality getblockheader result is required")
        confirmations = _integer(header.get("confirmations"), f"{capture['operator_id']}.finality.confirmations", 1)
        if active_hash != capture["bestblock"] or header.get("hash") != active_hash or header.get("height") != capture["height"]:
            raise ValueError(f"{capture['operator_id']}: finality observation does not retain the scan anchor")
        if confirmations != tip_height - capture["height"] + 1 or confirmations < minimum_anchor:
            raise ValueError(f"{capture['operator_id']}: anchor is not active with the required confirmation depth")
        chainwork = header.get("chainwork")
        if not isinstance(chainwork, str) or not _HEX_256.fullmatch(chainwork):
            raise ValueError(f"{capture['operator_id']}: finality chainwork must be 64 lowercase hex characters")
        finality_rows.append({
            "operator_id": capture["operator_id"],
            "tip_height": tip_height,
            "anchor_confirmations": confirmations,
            "chainwork": chainwork,
        })
        captures.append(capture)

    assert reference_rows is not None
    captures.sort(key=lambda row: row["operator_id"])
    finality_rows.sort(key=lambda row: row["operator_id"])
    artifact = {
        "schema_version": 1,
        "source_network": "bitcoin-mainnet",
        "anchor_height": captures[0]["height"],
        "anchor_hash": captures[0]["bestblock"],
        "minimum_utxo_confirmations": minimum_utxo,
        "minimum_anchor_confirmations": minimum_anchor,
        "operator_ids": [row["operator_id"] for row in captures],
        "finality_observations": finality_rows,
        "utxos": reference_rows,
        "total_satoshis": sum(row["amount_satoshis"] for row in reference_rows),
    }
    return {
        "valid": True,
        "evidence_hash": _obj_hash(artifact),
        "anchor_height": artifact["anchor_height"],
        "anchor_hash": artifact["anchor_hash"],
        "operator_count": len(captures),
        "utxo_count": len(reference_rows),
        "total_satoshis": artifact["total_satoshis"],
        "minimum_observed_anchor_confirmations": min(row["anchor_confirmations"] for row in finality_rows),
        "scope": "paired RPC evidence consistency only; not a proof of operator independence or source-chain truth",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Bitcoin Core UTXO evidence JSON")
    args = parser.parse_args(argv)
    try:
        with args.input.open("r", encoding="utf-8") as source:
            payload = json.load(source, parse_float=Decimal)
        if not isinstance(payload, dict):
            raise ValueError("evidence artifact must be an object")
        result = verify_evidence(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError) as error:
        print(json.dumps({"valid": False, "error": str(error)}, sort_keys=True, indent=2))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

