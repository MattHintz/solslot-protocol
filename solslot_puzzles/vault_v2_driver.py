"""RC22 vault helpers for reviewed SmartDeed/Sols operations."""
from __future__ import annotations

import hashlib
from typing import Optional

from chia.types.blockchain_format.coin import Coin
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import CoinSpend, make_spend
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD_HASH,
    puzzle_for_singleton,
    solution_for_singleton,
)
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.vault_driver import (
    AUTH_TYPE_BLS,
    AUTH_TYPE_SECP256K1,
    AUTH_TYPE_SECP256R1,
    DEFAULT_IDENTITY_ATTEST_ROOT,
    DEFAULT_ZKPASSPORT_BRIDGE_POLICY_HASH,
    eip712_typed_data_for_vault_spend,
    signing_message_for_vault_spend,
    validate_owner_pubkey_for_auth_type,
)


SPEND_AUTHORIZE_SOLS_SWAP = 0x73  # "s"
SPEND_ACCEPT_REDEMPTION = 0x64  # "d"
SPEND_AUTHORIZE_SGT_LOCK = 0x76  # "v"
VAULT_SOLS_SWAP_TAG = b"VSOL"
VAULT_REDEMPTION_ACCEPT_TAG = b"RDA1"
VAULT_SGT_LOCK_TAG = b"VSGT"

def vault_v2_inner_mod() -> Program:
    return load_puzzle("vault_singleton_inner_v2.clsp")


def vault_v2_inner_mod_hash() -> bytes32:
    return bytes32(vault_v2_inner_mod().get_tree_hash())


def puzzle_for_vault_v2_inner(
    *,
    vault_launcher_id: bytes32,
    owner_pubkey: bytes,
    auth_type: int,
    members_merkle_root: bytes32,
    pool_launcher_id: bytes32,
    identity_attest_root: bytes32 = DEFAULT_IDENTITY_ATTEST_ROOT,
    zkpassport_bridge_policy_hash: bytes32 = (
        DEFAULT_ZKPASSPORT_BRIDGE_POLICY_HASH
    ),
) -> Program:
    owner = validate_owner_pubkey_for_auth_type(owner_pubkey, auth_type)
    singleton_struct = Program.to(
        (
            SINGLETON_MOD_HASH,
            (vault_launcher_id, SINGLETON_LAUNCHER_HASH),
        )
    )
    return vault_v2_inner_mod().curry(
        singleton_struct,
        owner,
        auth_type,
        members_merkle_root,
        identity_attest_root,
        zkpassport_bridge_policy_hash,
        SINGLETON_MOD_HASH,
        pool_launcher_id,
        SINGLETON_LAUNCHER_HASH,
    )


def puzzle_for_vault_v2_full(**kwargs: object) -> Program:
    launcher_id = kwargs["vault_launcher_id"]
    if not isinstance(launcher_id, bytes32):
        raise TypeError("vault_launcher_id must be bytes32")
    return puzzle_for_singleton(
        launcher_id,
        puzzle_for_vault_v2_inner(**kwargs),
    )


def vault_sols_operation_announcement(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
) -> bytes:
    return b"S" + bytes(
        Program.to(
            [VAULT_SOLS_SWAP_TAG, operation_hash, vault_coin_id]
        ).get_tree_hash()
    )


def _sols_swap_intent(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
    *,
    pool_coin_id: bytes32,
    pool_inner_puzzle_hash: bytes32,
    quote_expires_at: int,
    deed_launcher_id: bytes32 | None = None,
    p2_vault_coin_id: bytes32 | None = None,
    smart_deed_inner_puzzle_hash: bytes32 | None = None,
) -> list[object]:
    for name, value in (
        ("operation_hash", operation_hash), ("vault_coin_id", vault_coin_id),
        ("pool_coin_id", pool_coin_id), ("pool_inner_puzzle_hash", pool_inner_puzzle_hash),
    ):
        if not isinstance(value, bytes32) or value == bytes32.zeros:
            raise ValueError(f"{name} must be a non-zero bytes32")
    if pool_coin_id == vault_coin_id:
        raise ValueError("pool input must differ from the vault input")
    if type(quote_expires_at) is not int or not 0 < quote_expires_at < 2**64:
        raise ValueError("quote_expires_at must be a positive uint64")
    fields = (deed_launcher_id, p2_vault_coin_id, smart_deed_inner_puzzle_hash)
    transfer = []
    if any(value is not None for value in fields):
        if not all(isinstance(value, bytes32) and value != bytes32.zeros for value in fields):
            raise ValueError("deed transfer fields must be non-zero bytes32 values supplied together")
        if p2_vault_coin_id in (vault_coin_id, pool_coin_id):
            raise ValueError("held input must differ from vault and pool inputs")
        transfer = list(fields)
    return [VAULT_SOLS_SWAP_TAG, operation_hash, vault_coin_id,
            [pool_coin_id, pool_inner_puzzle_hash], quote_expires_at, transfer]


def sols_swap_authorization_hash(
    operation_hash: bytes32, vault_coin_id: bytes32, **intent: object,
) -> bytes32:
    """Consensus commitment to the complete vault action, including no transfer."""
    return bytes32(Program.to(_sols_swap_intent(operation_hash, vault_coin_id, **intent)).get_tree_hash())


def eip712_typed_data_for_sols_swap(
    operation_hash: bytes32, vault_coin_id: bytes32, *, network: str = "testnet11", **intent: object,
) -> dict:
    return eip712_typed_data_for_vault_spend(
        bytes([SPEND_AUTHORIZE_SOLS_SWAP]),
        sols_swap_authorization_hash(operation_hash, vault_coin_id, **intent),
        vault_coin_id, network=network,
    )


def signing_digest_for_sols_swap(
    operation_hash: bytes32, vault_coin_id: bytes32, *, network: str = "testnet11", **intent: object,
) -> bytes32:
    return bytes32(signing_message_for_vault_spend(
        bytes([SPEND_AUTHORIZE_SOLS_SWAP]),
        sols_swap_authorization_hash(operation_hash, vault_coin_id, **intent),
        vault_coin_id, network=network,
    ))


def sgt_lock_operation_hash(
    *,
    vault_coin_id: bytes32,
    sgt_coin_id: bytes32,
    proposal_hash: bytes32,
    lock_deadline: int,
    locked_inner_puzzle_hash: bytes32,
) -> bytes32:
    if vault_coin_id == bytes32.zeros:
        raise ValueError("vault_coin_id must be non-zero")
    if sgt_coin_id == bytes32.zeros or sgt_coin_id == vault_coin_id:
        raise ValueError("sgt_coin_id must be non-zero and differ from the vault coin")
    if proposal_hash == bytes32.zeros:
        raise ValueError("proposal_hash must be non-zero")
    if not 0 < lock_deadline < 2**64:
        raise ValueError("lock_deadline must be a positive uint64")
    if locked_inner_puzzle_hash == bytes32.zeros:
        raise ValueError("locked_inner_puzzle_hash must be non-zero")
    return bytes32(
        Program.to(
            [
                VAULT_SGT_LOCK_TAG,
                vault_coin_id,
                sgt_coin_id,
                proposal_hash,
                lock_deadline,
                locked_inner_puzzle_hash,
            ]
        ).get_tree_hash()
    )


def eip712_typed_data_for_sgt_lock(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
) -> dict:
    return eip712_typed_data_for_vault_spend(
        bytes([SPEND_AUTHORIZE_SGT_LOCK]),
        operation_hash,
        vault_coin_id,
    )


def signing_digest_for_sgt_lock(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
) -> bytes32:
    return bytes32(
        signing_message_for_vault_spend(
            bytes([SPEND_AUTHORIZE_SGT_LOCK]),
            operation_hash,
            vault_coin_id,
        )
    )


def vault_sgt_lock_puzzle_announcement(
    *,
    vault_coin_id: bytes32,
    sgt_coin_id: bytes32,
    locked_inner_puzzle_hash: bytes32,
) -> bytes:
    return b"S" + bytes(
        Program.to(
            [vault_coin_id, sgt_coin_id, locked_inner_puzzle_hash]
        ).get_tree_hash()
    )


def vault_sgt_lock_coin_announcement_id(
    *,
    vault_coin_id: bytes32,
    sgt_coin_id: bytes32,
    locked_inner_puzzle_hash: bytes32,
) -> bytes32:
    message = b"S" + hashlib.sha256(
        bytes(vault_coin_id)
        + bytes(sgt_coin_id)
        + bytes(locked_inner_puzzle_hash)
    ).digest()
    return bytes32(hashlib.sha256(bytes(sgt_coin_id) + message).digest())


def inner_solution_for_p2_vault_sgt_lock(
    *,
    vault_coin_id: bytes32,
    vault_inner_puzzle_hash: bytes32,
    sgt_coin_id: bytes32,
    sgt_free_inner_puzzle_hash: bytes32,
    sgt_amount: int,
    locked_inner_puzzle_hash: bytes32,
) -> Program:
    if not 0 < sgt_amount < 2**64:
        raise ValueError("sgt_amount must be a positive uint64")
    if sgt_coin_id == bytes32.zeros or sgt_coin_id == vault_coin_id:
        raise ValueError("sgt_coin_id must be non-zero and differ from the vault coin")
    return Program.to(
        [
            vault_inner_puzzle_hash,
            vault_coin_id,
            sgt_coin_id,
            sgt_free_inner_puzzle_hash,
            sgt_amount,
            locked_inner_puzzle_hash,
        ]
    )


def inner_solution_for_sgt_lock(
    *,
    vault_coin_id: bytes32,
    vault_inner_puzzle_hash: bytes32,
    vault_amount: int,
    sgt_coin_id: bytes32,
    proposal_hash: bytes32,
    lock_deadline: int,
    locked_inner_puzzle_hash: bytes32,
    signature_data: Optional[bytes] = None,
) -> Program:
    if vault_amount <= 0:
        raise ValueError("vault_amount must be positive")
    sgt_lock_operation_hash(
        vault_coin_id=vault_coin_id,
        sgt_coin_id=sgt_coin_id,
        proposal_hash=proposal_hash,
        lock_deadline=lock_deadline,
        locked_inner_puzzle_hash=locked_inner_puzzle_hash,
    )
    return Program.to(
        [
            vault_coin_id,
            vault_inner_puzzle_hash,
            vault_amount,
            SPEND_AUTHORIZE_SGT_LOCK,
            [
                sgt_coin_id,
                proposal_hash,
                lock_deadline,
                locked_inner_puzzle_hash,
                signature_data or b"",
            ],
        ]
    )


def build_vault_sgt_lock_spend(
    *,
    vault_coin: Coin,
    vault_launcher_id: bytes32,
    owner_pubkey: bytes,
    auth_type: int,
    members_merkle_root: bytes32,
    pool_launcher_id: bytes32,
    identity_attest_root: bytes32,
    zkpassport_bridge_policy_hash: bytes32,
    sgt_coin_id: bytes32,
    proposal_hash: bytes32,
    lock_deadline: int,
    locked_inner_puzzle_hash: bytes32,
    lineage_proof: LineageProof,
    signature_data: Optional[bytes] = None,
) -> CoinSpend:
    inner = puzzle_for_vault_v2_inner(
        vault_launcher_id=vault_launcher_id,
        owner_pubkey=owner_pubkey,
        auth_type=auth_type,
        members_merkle_root=members_merkle_root,
        pool_launcher_id=pool_launcher_id,
        identity_attest_root=identity_attest_root,
        zkpassport_bridge_policy_hash=zkpassport_bridge_policy_hash,
    )
    full = puzzle_for_singleton(vault_launcher_id, inner)
    if vault_coin.puzzle_hash != full.get_tree_hash():
        raise ValueError("vault coin does not match the reviewed vault")
    inner_solution = inner_solution_for_sgt_lock(
        vault_coin_id=vault_coin.name(),
        vault_inner_puzzle_hash=bytes32(inner.get_tree_hash()),
        vault_amount=int(vault_coin.amount),
        sgt_coin_id=sgt_coin_id,
        proposal_hash=proposal_hash,
        lock_deadline=lock_deadline,
        locked_inner_puzzle_hash=locked_inner_puzzle_hash,
        signature_data=signature_data,
    )
    return make_spend(
        vault_coin,
        full,
        solution_for_singleton(
            lineage_proof,
            uint64(vault_coin.amount),
            inner_solution,
        ),
    )


def redemption_accept_operation_hash(
    *,
    vault_coin_id: bytes32,
    deed_launcher_id: bytes32,
    deed_commitment: bytes32,
    collection_id: bytes32,
    settlement_id: bytes32,
    payment_asset_id: bytes32,
    payment_amount: int,
    payment_recipient_inner_puzzle_hash: bytes32,
    payment_nonce: bytes32,
    payment_announcement_id: bytes32,
) -> bytes32:
    if not 0 < payment_amount < 2**64:
        raise ValueError("payment_amount must be a positive uint64")
    return bytes32(
        Program.to(
            [
                VAULT_REDEMPTION_ACCEPT_TAG,
                vault_coin_id,
                [
                    deed_launcher_id,
                    deed_commitment,
                    collection_id,
                    settlement_id,
                ],
                [
                    payment_asset_id,
                    payment_amount,
                    payment_recipient_inner_puzzle_hash,
                    payment_nonce,
                    payment_announcement_id,
                ],
            ]
        ).get_tree_hash()
    )


def eip712_typed_data_for_redemption_accept(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
) -> dict:
    return eip712_typed_data_for_vault_spend(
        bytes([SPEND_ACCEPT_REDEMPTION]),
        operation_hash,
        vault_coin_id,
    )


def signing_digest_for_redemption_accept(
    operation_hash: bytes32,
    vault_coin_id: bytes32,
) -> bytes32:
    return bytes32(
        signing_message_for_vault_spend(
            bytes([SPEND_ACCEPT_REDEMPTION]),
            operation_hash,
            vault_coin_id,
        )
    )


def inner_solution_for_redemption_accept(
    *,
    vault_coin_id: bytes32,
    vault_inner_puzzle_hash: bytes32,
    vault_amount: int,
    deed_launcher_id: bytes32,
    deed_commitment: bytes32,
    collection_id: bytes32,
    settlement_id: bytes32,
    payment_asset_id: bytes32,
    payment_amount: int,
    payment_recipient_inner_puzzle_hash: bytes32,
    payment_nonce: bytes32,
    payment_announcement_id: bytes32,
    signature_data: Optional[bytes] = None,
) -> Program:
    if vault_amount <= 0:
        raise ValueError("vault_amount must be positive")
    if not 0 < payment_amount < 2**64:
        raise ValueError("payment_amount must be a positive uint64")
    return Program.to(
        [
            vault_coin_id,
            vault_inner_puzzle_hash,
            vault_amount,
            SPEND_ACCEPT_REDEMPTION,
            [
                [
                    deed_launcher_id,
                    deed_commitment,
                    collection_id,
                    settlement_id,
                ],
                [
                    payment_asset_id,
                    payment_amount,
                    payment_recipient_inner_puzzle_hash,
                    payment_nonce,
                    payment_announcement_id,
                ],
                signature_data or b"",
            ],
        ]
    )


def build_vault_redemption_accept_spend(
    *,
    vault_coin: Coin,
    vault_launcher_id: bytes32,
    owner_pubkey: bytes,
    auth_type: int,
    members_merkle_root: bytes32,
    pool_launcher_id: bytes32,
    identity_attest_root: bytes32,
    zkpassport_bridge_policy_hash: bytes32,
    deed_launcher_id: bytes32,
    deed_commitment: bytes32,
    collection_id: bytes32,
    settlement_id: bytes32,
    payment_asset_id: bytes32,
    payment_amount: int,
    payment_recipient_inner_puzzle_hash: bytes32,
    payment_nonce: bytes32,
    payment_announcement_id: bytes32,
    lineage_proof: LineageProof,
    signature_data: Optional[bytes] = None,
) -> CoinSpend:
    if identity_attest_root == DEFAULT_IDENTITY_ATTEST_ROOT:
        raise ValueError("vault must have a zkPassport attestation")
    if (
        zkpassport_bridge_policy_hash
        == DEFAULT_ZKPASSPORT_BRIDGE_POLICY_HASH
    ):
        raise ValueError("zkPassport bridge policy must be pinned")
    inner = puzzle_for_vault_v2_inner(
        vault_launcher_id=vault_launcher_id,
        owner_pubkey=owner_pubkey,
        auth_type=auth_type,
        members_merkle_root=members_merkle_root,
        pool_launcher_id=pool_launcher_id,
        identity_attest_root=identity_attest_root,
        zkpassport_bridge_policy_hash=zkpassport_bridge_policy_hash,
    )
    full = puzzle_for_singleton(vault_launcher_id, inner)
    if vault_coin.puzzle_hash != full.get_tree_hash():
        raise ValueError("vault coin does not match the reviewed vault")
    inner_solution = inner_solution_for_redemption_accept(
        vault_coin_id=vault_coin.name(),
        vault_inner_puzzle_hash=bytes32(inner.get_tree_hash()),
        vault_amount=int(vault_coin.amount),
        deed_launcher_id=deed_launcher_id,
        deed_commitment=deed_commitment,
        collection_id=collection_id,
        settlement_id=settlement_id,
        payment_asset_id=payment_asset_id,
        payment_amount=payment_amount,
        payment_recipient_inner_puzzle_hash=(
            payment_recipient_inner_puzzle_hash
        ),
        payment_nonce=payment_nonce,
        payment_announcement_id=payment_announcement_id,
        signature_data=signature_data,
    )
    return make_spend(
        vault_coin,
        full,
        solution_for_singleton(
            lineage_proof,
            uint64(vault_coin.amount),
            inner_solution,
        ),
    )


def inner_solution_for_sols_swap(
    *,
    vault_coin_id: bytes32,
    vault_inner_puzzle_hash: bytes32,
    vault_amount: int,
    operation_hash: bytes32,
    pool_coin_id: bytes32,
    pool_inner_puzzle_hash: bytes32,
    quote_expires_at: int,
    signature_data: Optional[bytes] = None,
    deed_launcher_id: bytes32 | None = None,
    p2_vault_coin_id: bytes32 | None = None,
    smart_deed_inner_puzzle_hash: bytes32 | None = None,
) -> Program:
    if type(vault_amount) is not int or not 0 < vault_amount < 2**64:
        raise ValueError("vault_amount must be a positive uint64")
    intent = _sols_swap_intent(
        operation_hash, vault_coin_id, pool_coin_id=pool_coin_id,
        pool_inner_puzzle_hash=pool_inner_puzzle_hash, quote_expires_at=quote_expires_at,
        deed_launcher_id=deed_launcher_id, p2_vault_coin_id=p2_vault_coin_id,
        smart_deed_inner_puzzle_hash=smart_deed_inner_puzzle_hash,
    )
    return Program.to(
        [
            vault_coin_id,
            vault_inner_puzzle_hash,
            vault_amount,
            SPEND_AUTHORIZE_SOLS_SWAP,
            [
                operation_hash,
                quote_expires_at,
                signature_data or b"",
                intent[5],
                intent[3],
            ],
        ]
    )


def build_vault_sols_swap_spend(
    *,
    vault_coin: Coin,
    vault_launcher_id: bytes32,
    owner_pubkey: bytes,
    auth_type: int,
    members_merkle_root: bytes32,
    pool_launcher_id: bytes32,
    identity_attest_root: bytes32,
    zkpassport_bridge_policy_hash: bytes32,
    operation_hash: bytes32,
    pool_coin_id: bytes32,
    pool_inner_puzzle_hash: bytes32,
    quote_expires_at: int,
    lineage_proof: LineageProof,
    signature_data: Optional[bytes] = None,
    deed_launcher_id: bytes32 | None = None,
    p2_vault_coin_id: bytes32 | None = None,
    smart_deed_inner_puzzle_hash: bytes32 | None = None,
    generation_vault: bool = False,
    network: str = "testnet11",
) -> CoinSpend:
    if identity_attest_root == DEFAULT_IDENTITY_ATTEST_ROOT:
        raise ValueError("vault must have a zkPassport attestation")
    if (
        zkpassport_bridge_policy_hash
        == DEFAULT_ZKPASSPORT_BRIDGE_POLICY_HASH
    ):
        raise ValueError("zkPassport bridge policy must be pinned")
    if type(generation_vault) is not bool:
        raise ValueError('vault generation selection must be boolean')
    if not generation_vault and network != "testnet11":
        raise ValueError("legacy vault signing uses the Ethereum Sepolia domain")
    arguments = dict(
        vault_launcher_id=vault_launcher_id,
        owner_pubkey=owner_pubkey,
        auth_type=auth_type,
        members_merkle_root=members_merkle_root,
        pool_launcher_id=pool_launcher_id,
        identity_attest_root=identity_attest_root,
        zkpassport_bridge_policy_hash=zkpassport_bridge_policy_hash,
    )
    if generation_vault:
        from solslot_puzzles.generation_vault import vault_inner
        inner = vault_inner(network=network, **arguments)
    else:
        inner = puzzle_for_vault_v2_inner(**arguments)
    full = puzzle_for_singleton(vault_launcher_id, inner)
    if vault_coin.puzzle_hash != full.get_tree_hash():
        raise ValueError("vault coin does not match the reviewed vault")
    inner_solution = inner_solution_for_sols_swap(
        vault_coin_id=vault_coin.name(),
        vault_inner_puzzle_hash=bytes32(inner.get_tree_hash()),
        vault_amount=int(vault_coin.amount),
        operation_hash=operation_hash,
        pool_coin_id=pool_coin_id,
        pool_inner_puzzle_hash=pool_inner_puzzle_hash,
        quote_expires_at=quote_expires_at,
        signature_data=signature_data,
        deed_launcher_id=deed_launcher_id,
        p2_vault_coin_id=p2_vault_coin_id,
        smart_deed_inner_puzzle_hash=smart_deed_inner_puzzle_hash,
    )
    solution = solution_for_singleton(
        lineage_proof,
        uint64(vault_coin.amount),
        inner_solution,
    )
    return make_spend(vault_coin, full, solution)


__all__ = [
    "sols_swap_authorization_hash",
    "SPEND_AUTHORIZE_SOLS_SWAP",
    "SPEND_ACCEPT_REDEMPTION",
    "SPEND_AUTHORIZE_SGT_LOCK",
    "VAULT_SOLS_SWAP_TAG",
    "VAULT_REDEMPTION_ACCEPT_TAG",
    "VAULT_SGT_LOCK_TAG",
    "vault_v2_inner_mod",
    "vault_v2_inner_mod_hash",
    "puzzle_for_vault_v2_inner",
    "puzzle_for_vault_v2_full",
    "vault_sols_operation_announcement",
    "eip712_typed_data_for_sols_swap",
    "signing_digest_for_sols_swap",
    "sgt_lock_operation_hash",
    "eip712_typed_data_for_sgt_lock",
    "signing_digest_for_sgt_lock",
    "vault_sgt_lock_puzzle_announcement",
    "vault_sgt_lock_coin_announcement_id",
    "inner_solution_for_p2_vault_sgt_lock",
    "inner_solution_for_sgt_lock",
    "build_vault_sgt_lock_spend",
    "redemption_accept_operation_hash",
    "eip712_typed_data_for_redemption_accept",
    "signing_digest_for_redemption_accept",
    "inner_solution_for_redemption_accept",
    "build_vault_redemption_accept_spend",
    "inner_solution_for_sols_swap",
    "build_vault_sols_swap_spend",
    "AUTH_TYPE_BLS",
    "AUTH_TYPE_SECP256R1",
    "AUTH_TYPE_SECP256K1",
]
