"""Opt-in Ethereum beacon light-client verification primitives.

This module is deliberately independent of QBC consensus and migration paths.
It implements the sync-committee proof boundary; callers must configure an
operator-reviewed weak-subjectivity checkpoint and the complete fork schedule.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

from .ethereum_ssz import verify_ssz_merkle_branch

SYNC_COMMITTEE_SIZE = 512
SYNC_COMMITTEE_PERIOD_EPOCHS = 256
DOMAIN_SYNC_COMMITTEE = bytes.fromhex("07000000")
_BLS_DST = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"


def _bytes(value: Any, size: int, name: str) -> bytes:
    if isinstance(value, str):
        try:
            value = bytes.fromhex(value.removeprefix("0x"))
        except ValueError as exc:
            raise ValueError(f"{name} must be hex bytes") from exc
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")
    return value


def _uint_root(value: Any, bits: int = 64) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << bits:
        raise ValueError(f"uint{bits} value out of range")
    return value.to_bytes(32, "little")


def _merkleize(chunks: Iterable[bytes], limit: int | None = None) -> bytes:
    values = list(chunks)
    if limit is not None and len(values) > limit:
        raise ValueError("SSZ list exceeds its limit")
    if any(not isinstance(v, bytes) or len(v) != 32 for v in values):
        raise ValueError("SSZ chunks must be 32 bytes")
    width = max(1, 1 << (max(1, limit or len(values)) - 1).bit_length())
    values.extend([bytes(32)] * (width - len(values)))
    while len(values) > 1:
        values = [hashlib.sha256(values[i] + values[i + 1]).digest() for i in range(0, len(values), 2)]
    return values[0]


def _container_root(fields: Iterable[bytes]) -> bytes:
    values = list(fields)
    return _merkleize(values, len(values))


def _header_root(header: dict[str, Any]) -> bytes:
    required = ("slot", "proposer_index", "parent_root", "state_root", "body_root")
    if not isinstance(header, dict) or set(header) != set(required):
        raise ValueError("beacon header must contain exactly the consensus fields")
    return _container_root([
        _uint_root(header["slot"]), _uint_root(header["proposer_index"]),
        _bytes(header["parent_root"], 32, "parent_root"),
        _bytes(header["state_root"], 32, "state_root"),
        _bytes(header["body_root"], 32, "body_root"),
    ])


def _pubkey_root(pubkey: bytes) -> bytes:
    return _merkleize([pubkey[:32], pubkey[32:] + bytes(16)], 2)


def _committee_root(committee: dict[str, Any]) -> bytes:
    keys = committee.get("pubkeys") if isinstance(committee, dict) else None
    if not isinstance(committee, dict) or set(committee) != {"pubkeys", "aggregate_pubkey"}:
        raise ValueError("sync committee must contain exactly pubkeys and aggregate_pubkey")
    if not isinstance(keys, list) or len(keys) != SYNC_COMMITTEE_SIZE:
        raise ValueError("sync committee must contain exactly 512 public keys")
    roots = [_pubkey_root(_bytes(k, 48, "sync committee public key")) for k in keys]
    return _container_root([_merkleize(roots, SYNC_COMMITTEE_SIZE), _pubkey_root(_bytes(committee.get("aggregate_pubkey"), 48, "aggregate_pubkey"))])


def _is_empty_committee(committee: Any) -> bool:
    if committee is None:
        return True
    if not isinstance(committee, dict) or set(committee) != {"pubkeys", "aggregate_pubkey"}:
        return False
    keys = committee.get("pubkeys")
    return isinstance(keys, list) and len(keys) == SYNC_COMMITTEE_SIZE and all(
        key in (bytes(48), "0x" + "00" * 48) for key in keys
    ) and committee.get("aggregate_pubkey") in (bytes(48), "0x" + "00" * 48)


def _branch(leaf: bytes, branch: Any, gindex: int, root: bytes) -> bool:
    return verify_ssz_merkle_branch(leaf_root=leaf, branch=[_bytes(x, 32, "branch node") for x in branch], generalized_index=gindex, expected_root=root)


@dataclass(frozen=True)
class Fork:
    epoch: int
    version: bytes
    name: str


class LightClientConfig:
    """Immutable chain preset, genesis data, and ordered fork schedule."""
    def __init__(self, *, genesis_time: int, genesis_validators_root: bytes, slots_per_epoch: int, forks: list[Fork]):
        if isinstance(genesis_time, bool) or not isinstance(genesis_time, int) or genesis_time < 0:
            raise ValueError("genesis_time must be a non-negative integer")
        if isinstance(slots_per_epoch, bool) or not isinstance(slots_per_epoch, int) or slots_per_epoch <= 0:
            raise ValueError("slots_per_epoch must be positive")
        if not forks or forks[0].epoch != 0 or any(f.epoch < 0 or len(f.version) != 4 for f in forks):
            raise ValueError("fork schedule must begin at epoch 0 and use 4-byte versions")
        if any(a.epoch >= b.epoch for a, b in zip(forks, forks[1:])):
            raise ValueError("fork schedule epochs must be strictly increasing")
        if any(f.name not in {"altair", "bellatrix", "capella", "deneb", "electra", "fulu"} for f in forks):
            raise ValueError("unsupported fork in schedule; refusing unknown consensus schema")
        self.genesis_time = genesis_time
        self.genesis_validators_root = _bytes(genesis_validators_root, 32, "genesis_validators_root")
        self.slots_per_epoch = slots_per_epoch
        self.forks = tuple(forks)

    def epoch_at_slot(self, slot: int) -> int:
        if isinstance(slot, bool) or not isinstance(slot, int) or slot < 0:
            raise ValueError("slot must be a non-negative integer")
        return slot // self.slots_per_epoch

    def fork_at_epoch(self, epoch: int) -> Fork:
        active = self.forks[0]
        for fork in self.forks:
            if fork.epoch > epoch:
                break
            active = fork
        return active

    def gindices_at_slot(self, slot: int) -> tuple[int, int, int]:
        # Electra changes BeaconState field positions. Prior supported forks use
        # the frozen Altair generalized indices per the consensus specification.
        if self.fork_at_epoch(self.epoch_at_slot(slot)).name in {"electra", "fulu"}:
            return 169, 86, 87
        return 105, 54, 55

    def signing_root(self, header: dict[str, Any], signature_slot: int) -> bytes:
        if signature_slot <= 0:
            raise ValueError("signature_slot must be greater than genesis slot")
        fork = self.fork_at_epoch(self.epoch_at_slot(signature_slot - 1))
        fork_data_root = _container_root([fork.version + bytes(28), self.genesis_validators_root])
        domain = DOMAIN_SYNC_COMMITTEE + fork_data_root[:28]
        return _container_root([_header_root(header), domain])


def verify_sync_committee_signature(*, committee: dict[str, Any], bits: bytes, signature: bytes, message: bytes) -> int:
    """Verify Ethereum's 512-bit sync aggregate and return participant count."""
    bits = _bytes(bits, 64, "sync_committee_bits")
    signature = _bytes(signature, 96, "sync_committee_signature")
    keys = committee.get("pubkeys") if isinstance(committee, dict) else None
    if not isinstance(keys, list) or len(keys) != SYNC_COMMITTEE_SIZE:
        raise ValueError("sync committee must contain exactly 512 public keys")
    participants = [
        _bytes(key, 48, "sync committee public key")
        for i, key in enumerate(keys) if bits[i // 8] & (1 << (i % 8))
    ]
    if not participants:
        raise ValueError("sync aggregate has no participants")
    try:
        from py_ecc.bls import G2ProofOfPossession
        valid = G2ProofOfPossession.FastAggregateVerify(participants, _bytes(message, 32, "signing_root"), signature)
    except Exception as exc:
        raise ValueError("BLS verification failed on malformed input") from exc
    if not valid:
        raise ValueError("invalid sync committee BLS signature")
    return len(participants)


@dataclass
class LightClientStore:
    config: LightClientConfig
    finalized_header: dict[str, Any]
    optimistic_header: dict[str, Any]
    current_sync_committee: dict[str, Any]
    next_sync_committee: dict[str, Any] | None = None
    previous_max_active_participants: int = 0
    current_max_active_participants: int = 0

    @classmethod
    def initialize(cls, *, config: LightClientConfig, trusted_block_root: bytes, bootstrap: dict[str, Any]) -> "LightClientStore":
        if not isinstance(bootstrap, dict) or set(bootstrap) != {"header", "current_sync_committee", "current_sync_committee_branch"}:
            raise ValueError("bootstrap must contain exactly the consensus fields")
        if not isinstance(bootstrap["header"], dict) or set(bootstrap["header"]) != {"beacon"}:
            raise ValueError("bootstrap header schema is unsupported")
        header = bootstrap.get("header", {}).get("beacon")
        if not isinstance(header, dict) or _header_root(header) != _bytes(trusted_block_root, 32, "trusted_block_root"):
            raise ValueError("bootstrap header does not match trusted checkpoint root")
        _, current_gindex, _ = config.gindices_at_slot(header["slot"])
        committee = bootstrap.get("current_sync_committee")
        if not _branch(_committee_root(committee), bootstrap.get("current_sync_committee_branch"), current_gindex, _bytes(header["state_root"], 32, "state_root")):
            raise ValueError("bootstrap sync committee branch is invalid")
        _validate_execution_header(config, bootstrap["header"], header)
        return cls(config, header, header, committee)

    def process_update(self, update: dict[str, Any], *, current_slot: int) -> None:
        """Validate one full LightClientUpdate then atomically advance state."""
        cfg = self.config
        expected = {"attested_header", "next_sync_committee", "next_sync_committee_branch", "finalized_header", "finality_branch", "sync_aggregate", "signature_slot"}
        if not isinstance(update, dict) or set(update) != expected:
            raise ValueError("update must contain exactly the LightClientUpdate fields")
        for name in ("attested_header", "finalized_header"):
            if not isinstance(update[name], dict) or "beacon" not in update[name]:
                raise ValueError("light-client header is malformed")
        if not isinstance(update["sync_aggregate"], dict) or set(update["sync_aggregate"]) != {"sync_committee_bits", "sync_committee_signature"}:
            raise ValueError("sync aggregate schema is unsupported")
        attested = update.get("attested_header", {}).get("beacon")
        finalized = update.get("finalized_header", {}).get("beacon")
        sig_slot = update.get("signature_slot")
        if not isinstance(attested, dict) or not isinstance(finalized, dict):
            raise ValueError("update headers are malformed")
        _validate_execution_header(cfg, update["attested_header"], attested)
        if finalized.get("slot") != 0:
            _validate_execution_header(cfg, update["finalized_header"], finalized)
        a_slot, f_slot = attested.get("slot"), finalized.get("slot")
        if not (isinstance(sig_slot, int) and not isinstance(sig_slot, bool) and current_slot >= sig_slot > a_slot >= f_slot):
            raise ValueError("update slot ordering is invalid")
        if current_slot < 0:
            raise ValueError("current_slot is invalid")
        store_period = cfg.epoch_at_slot(self.finalized_header["slot"]) // SYNC_COMMITTEE_PERIOD_EPOCHS
        sig_period = cfg.epoch_at_slot(sig_slot) // SYNC_COMMITTEE_PERIOD_EPOCHS
        if sig_period not in ((store_period, store_period + 1) if self.next_sync_committee else (store_period,)):
            raise ValueError("update skips or lacks the required sync committee period")
        bits = _bytes(update.get("sync_aggregate", {}).get("sync_committee_bits"), 64, "sync_committee_bits")
        participants = sum(b.bit_count() for b in bits)
        if participants == 0:
            raise ValueError("sync aggregate has no participants")
        finalized_root = _header_root(finalized) if f_slot else bytes(32)
        finality_branch = update.get("finality_branch", [])
        finality_gindex, _, next_gindex = cfg.gindices_at_slot(a_slot)
        if f_slot == 0:
            if not isinstance(finality_branch, list) or len(finality_branch) != finality_gindex.bit_length() - 1 or any(_bytes(x, 32, "finality branch node") != bytes(32) for x in finality_branch):
                raise ValueError("genesis finality update must use the empty branch")
        elif not _branch(finalized_root, finality_branch, finality_gindex, _bytes(attested["state_root"], 32, "attested state_root")):
            raise ValueError("finality branch is invalid")
        committee = update.get("next_sync_committee")
        committee_branch = update.get("next_sync_committee_branch", [])
        if not isinstance(committee_branch, list) or len(committee_branch) != next_gindex.bit_length() - 1:
            raise ValueError("next sync committee branch has incorrect depth")
        has_next = any(_bytes(x, 32, "committee branch node") != bytes(32) for x in committee_branch)
        attested_period = cfg.epoch_at_slot(a_slot) // SYNC_COMMITTEE_PERIOD_EPOCHS
        has_relevant_committee = has_next and attested_period == store_period
        if a_slot <= self.finalized_header["slot"] and not has_relevant_committee:
            raise ValueError("update is stale or irrelevant to the current light-client state")
        if has_next:
            if cfg.epoch_at_slot(a_slot) // SYNC_COMMITTEE_PERIOD_EPOCHS == store_period and self.next_sync_committee is not None and committee != self.next_sync_committee:
                raise ValueError("authenticated next committee conflicts with the stored committee")
            if not _branch(_committee_root(committee), committee_branch, next_gindex, _bytes(attested["state_root"], 32, "attested state_root")):
                raise ValueError("next sync committee branch is invalid")
        elif not _is_empty_committee(committee):
            raise ValueError("committee supplied without a committee proof")
        active = self.current_sync_committee if sig_period == store_period else self.next_sync_committee
        if active is None:
            raise ValueError("signature period committee is unknown")
        signing_root = cfg.signing_root(attested, sig_slot)
        verify_sync_committee_signature(committee=active, bits=bits, signature=update.get("sync_aggregate", {}).get("sync_committee_signature"), message=signing_root)
        # Publish state only after every proof and signature validates.
        threshold = max(self.previous_max_active_participants, self.current_max_active_participants) // 2
        new_max_active_participants = max(self.current_max_active_participants, participants)
        has_finality = f_slot > 0
        finalized_period = cfg.epoch_at_slot(f_slot) // SYNC_COMMITTEE_PERIOD_EPOCHS
        finalized_next_committee = (
            self.next_sync_committee is None and has_next and has_finality
            and finalized_period == attested_period
        )
        if participants * 3 >= SYNC_COMMITTEE_SIZE * 2 and (
            f_slot > self.finalized_header["slot"] or finalized_next_committee
        ):
            if finalized_period > store_period:
                if self.next_sync_committee is None:
                    raise ValueError("cannot advance period without an authenticated next committee")
        self.current_max_active_participants = new_max_active_participants
        if participants * 3 >= SYNC_COMMITTEE_SIZE * 2 and (
            f_slot > self.finalized_header["slot"] or finalized_next_committee
        ):
            if finalized_period > store_period:
                # The previous guard above guarantees the committee is present.
                self.current_sync_committee, self.next_sync_committee = self.next_sync_committee, committee
                self.previous_max_active_participants = self.current_max_active_participants
                self.current_max_active_participants = 0
            elif has_next:
                self.next_sync_committee = committee
            if f_slot > self.finalized_header["slot"]:
                self.finalized_header = finalized
        if participants > threshold and a_slot > self.optimistic_header["slot"]:
            self.optimistic_header = attested


def _validate_execution_header(config: LightClientConfig, light_header: dict[str, Any], beacon: dict[str, Any]) -> None:
    """Bind Capella+ execution payload header to beacon body_root."""
    fork = config.fork_at_epoch(config.epoch_at_slot(beacon["slot"])).name
    if fork in ("altair", "bellatrix"):
        if set(light_header) != {"beacon"}:
            raise ValueError("pre-Capella light-client header must contain only beacon header")
        if light_header.get("execution") is not None or light_header.get("execution_branch") not in (None, []):
            raise ValueError("execution fields are not valid before Capella")
        return
    payload = light_header.get("execution")
    branch = light_header.get("execution_branch")
    if set(light_header) != {"beacon", "execution", "execution_branch"}:
        raise ValueError("post-Capella light-client header must contain exact execution fields")
    if not isinstance(payload, dict) or not isinstance(branch, list):
        raise ValueError("post-Capella light-client header needs execution data and branch")
    payload_fields = {
        "parent_hash", "fee_recipient", "state_root", "receipts_root", "logs_bloom",
        "prev_randao", "block_number", "gas_limit", "gas_used", "timestamp",
        "extra_data", "base_fee_per_gas", "block_hash", "transactions_root", "withdrawals_root",
    }
    if fork in ("deneb", "electra", "fulu"):
        payload_fields |= {"blob_gas_used", "excess_blob_gas"}
    if set(payload) != payload_fields:
        raise ValueError("execution payload header fields do not match the active fork schema")
    logs_bloom = _bytes(payload.get("logs_bloom"), 256, "execution logs_bloom")
    common = [
        _bytes(payload.get("parent_hash"), 32, "execution parent_hash"),
        _bytes(payload.get("fee_recipient"), 20, "execution fee_recipient") + bytes(12),
        _bytes(payload.get("state_root"), 32, "execution state_root"),
        _bytes(payload.get("receipts_root"), 32, "execution receipts_root"),
        _merkleize([logs_bloom[i:i + 32] for i in range(0, 256, 32)], 8),
        _bytes(payload.get("prev_randao"), 32, "execution prev_randao"),
        _uint_root(payload.get("block_number")), _uint_root(payload.get("gas_limit")),
        _uint_root(payload.get("gas_used")), _uint_root(payload.get("timestamp")),
    ]
    extra = payload.get("extra_data")
    if not isinstance(extra, bytes) or len(extra) > 32:
        raise ValueError("execution extra_data must be bytes of length at most 32")
    extra_chunk = extra.ljust(32, b"\0")
    extra_root = _container_root([extra_chunk, _uint_root(len(extra))])
    base_fee = payload.get("base_fee_per_gas")
    if isinstance(base_fee, str):
        try:
            base_fee = int(base_fee, 0)
        except ValueError as exc:
            raise ValueError("base_fee_per_gas must be an integer or integer string") from exc
    common += [extra_root, _uint_root(base_fee, 256), _bytes(payload.get("block_hash"), 32, "execution block_hash"), _bytes(payload.get("transactions_root"), 32, "transactions_root"), _bytes(payload.get("withdrawals_root"), 32, "withdrawals_root")]
    if fork in ("deneb", "electra"):
        common += [_uint_root(payload.get("blob_gas_used")), _uint_root(payload.get("excess_blob_gas"))]
    elif "blob_gas_used" in payload or "excess_blob_gas" in payload:
        raise ValueError("blob gas fields are not valid before Deneb")
    if not _branch(_container_root(common), branch, 25, _bytes(beacon["body_root"], 32, "body_root")):
        raise ValueError("execution payload header branch does not match beacon body root")
