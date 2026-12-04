"""Read a protected cash quote from the holder's own Testnet11 node. No wallet or sender."""

import json
import time
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources import files

import yaml
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD_HASH,
    puzzle_for_singleton,
)
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs.sized_bytes import bytes32

from .cash_offer_inputs import hx, matching_inputs
from .generation_available_cash import accounting, backing, compiled, kernel
from .generation_economic_reader import (
    decode_initial_economic_inner,
    reconstruct_economic_successor,
)
from .generation_pool import GenerationPool, verify_cash_generation_authorities
from .generation_registry import PauseScope, singleton_struct
from .generation_registry_reader import (
    decode_registry_inner,
    exact_list,
    reconstruct_registry_successor,
)
from .generation_sgt import GenesisIssuancePlan, build_initial_issuance
from .generation_statutes import GenerationStatutes
from .generation_transactions import SingletonTip
from .vault_driver import parse_vault_inner_puzzle, puzzle_hash_for_p2_vault

MAX_HOPS = 128
COST = 11_000_000_000


def sid(x):
    v = bytes32(x.rest().first().as_atom())
    if x != singleton_struct(v):
        raise ValueError("Noncanonical singleton authority")
    return v


def program_blob(x):
    if len(bytes(x)) > 600_000:
        raise ValueError("Public coin spend exceeds the supported inspection size")
    return Program.from_bytes(bytes(x))


def only_child(sp):
    coins, _ = compute_additions_with_cost(sp, max_cost=COST)
    odd = [c for c in coins if c.amount % 2]
    if len(odd) != 1 or odd[0].amount != 1:
        raise ValueError("Missing the unique singleton successor")
    return odd[0]


async def record(node, identity):
    r = await node.get_coin_record_by_name(identity)
    if r is None or r.coin.name() != identity or r.confirmed_block_index <= 0:
        raise ValueError("The node cannot confirm the exact source coin")
    return r


async def spent(node, r):
    if not r.spent_block_index:
        raise ValueError("The required parent has no confirmed spend")
    s = await node.get_puzzle_and_solution(r.coin.name(), r.spent_block_index)
    if (
        s is None
        or s.coin != r.coin
        or program_blob(s.puzzle_reveal).get_tree_hash() != r.coin.puzzle_hash
    ):
        raise ValueError("Wrong reveal for a confirmed coin")
    program_blob(s.solution)
    return s


async def launched(node, launcher):
    r = await record(node, launcher)
    if r.coin.puzzle_hash != SINGLETON_LAUNCHER_HASH or r.coin.amount != 1:
        raise ValueError("The supplied ID is not a standard singleton launcher")
    p = await spent(node, r)
    return p, only_child(p), r.spent_block_index


async def successor(node, coin, height):
    r = await record(node, coin.name())
    if r.coin != coin or r.confirmed_block_index != height:
        raise ValueError("The successor is missing from the parent spend height")
    return r


def singleton_inner(spend, launcher):
    m, args = program_blob(spend.puzzle_reveal).uncurry()
    structure, inner = exact_list(args, 2)
    if m.get_tree_hash() != SINGLETON_MOD_HASH or sid(structure) != launcher:
        raise ValueError("Singleton lineage changed")
    return inner


async def history(node, launcher, decoder, advance):
    parent, coin, height = await launched(node, launcher)
    obj = None
    for _ in range(MAX_HOPS + 1):
        r = await successor(node, coin, height)
        if not r.spent_block_index:
            if obj is None:
                raise ValueError(
                    "The original authority puzzle has not been revealed on chain"
                )
            return obj, SingletonTip(launcher, obj.inner(), coin, parent).validate()
        spend = await spent(node, r)
        if obj is None:
            obj = decoder(singleton_inner(spend, launcher))
        step = advance(spend, obj)
        obj, parent, coin, height = (
            step.after,
            spend,
            step.successor,
            r.spent_block_index,
        )
    raise ValueError("The independent history exceeds the supported 128 transitions")


async def sgt_origin(node, identifier):
    r = await record(node, identifier)
    s = await spent(node, r)
    # The original CAT inner solution contains the uncurried TAIL and its actual
    # invocation. Rebuild the entire original issuance, including its Merkle inserts.
    raw = program_blob(s.solution).first().first()
    xs = exact_list(raw.uncurry()[1], 11)
    plan = GenesisIssuancePlan(
        bytes32(xs[0].as_atom()),
        bytes32(xs[1].as_atom()),
        sid(xs[2]),
        sid(xs[3]),
        bytes32(xs[4].as_atom()),
        tuple(bytes32(y.as_atom()) for y in exact_list(xs[5], 3)),
        bytes32(xs[10].as_atom()),
    )
    if raw != plan.tail() or build_initial_issuance(plan).eve_spend != s:
        raise ValueError("Unrecognized original SGT issuance")
    return plan.bindings()


async def peak(node, now):
    info = await node.get_network_info()
    net = yaml.safe_load(
        files("chia.util").joinpath("initial-config.yaml").read_text()
    )["network_overrides"]["constants"]["testnet11"]
    if (
        info.get("network_name") != "testnet11"
        or info.get("network_prefix") != "txch"
        or bytes32.from_hexstr(info.get("genesis_challenge", ""))
        != bytes32.from_hexstr(net["GENESIS_CHALLENGE"])
    ):
        raise ValueError("The local node is not on Chia Testnet11")
    cfg = await node.get_constants()
    if cfg.GENESIS_CHALLENGE != bytes32.from_hexstr(
        net["GENESIS_CHALLENGE"]
    ) or cfg.AGG_SIG_ME_ADDITIONAL_DATA != bytes32.from_hexstr(
        net["AGG_SIG_ME_ADDITIONAL_DATA"]
    ):
        raise ValueError("The local node has different network constants")
    state = await node.get_blockchain_state()
    p = state.get("peak")
    sync = state.get("sync", {})
    if (
        p is None
        or not p.height
        or sync.get("synced") is not True
        or sync.get("sync_mode") is not False
    ):
        raise ValueError("Wait for the local node to sync")
    tx = (
        p
        if p.timestamp is not None
        else await node.get_block_record(p.prev_transaction_block_hash)
    )
    if (
        tx is None
        or tx.timestamp is None
        or tx.height > p.height
        or (
            p.timestamp is None
            and (
                tx.header_hash != p.prev_transaction_block_hash
                or tx.height != p.prev_transaction_block_height
            )
        )
        or not now - 600 <= int(tx.timestamp) <= now + 60
    ):
        raise ValueError("The chain time is too far from the local clock")
    return p


async def vault_tip(node, launcher, pool, public_inner):
    parent, coin, h = await launched(node, launcher)
    last = None
    for _ in range(MAX_HOPS + 1):
        rec = await successor(node, coin, h)
        if not rec.spent_block_index:
            inner = public_inner if public_inner is not None else last
            if (
                inner is None
                or puzzle_for_singleton(launcher, inner).get_tree_hash()
                != coin.puzzle_hash
            ):
                raise ValueError(
                    "Supply the current public vault inner puzzle from your wallet; an unspent puzzle hash does not reveal it"
                )
            s = parse_vault_inner_puzzle(inner)
            if (
                sid(s.singleton_struct) != launcher
                or s.pool_launcher_id != pool
                or s.pool_singleton_mod_hash != SINGLETON_MOD_HASH
                or s.pool_launcher_puzzle_hash != SINGLETON_LAUNCHER_HASH
            ):
                raise ValueError("The receiving vault belongs to another pool")
            return coin
        parent = await spent(node, rec)
        last = singleton_inner(parent, launcher)
        coin = only_child(parent)
        h = rec.spent_block_index
    raise ValueError("The receiving vault exceeds the supported history bound")


@dataclass(frozen=True)
class Source:
    pool: bytes32
    vault: bytes32
    asset: bytes32
    cash_coin: bytes32
    sgt_eve: bytes32


async def node_quote(
    node,
    source: Source,
    tender: int,
    *,
    vault_inner=None,
    pool_coin=None,
    registry_coin=None,
    clock=time.time,
    lifetime=300,
):
    if (
        type(tender) is not int
        or not 0 < tender < 2**64
        or type(lifetime) is not int
        or not 30 <= lifetime <= 600
    ):
        raise ValueError("Use a positive whole SOLS atomic amount and 30–600 seconds")
    at = int(clock())
    start = await peak(node, at)
    sgt = await sgt_origin(node, source.sgt_eve)

    def decode_pool(inner):
        mod, args = inner.uncurry()
        if mod not in (kernel(), compiled("generation_pool_reserve_sale_v5")):
            raise ValueError("Unsupported cash reserve")
        return decode_initial_economic_inner(
            inner,
            generation=sgt.generation,
            governance_id=sgt.governance_launcher_id,
            registry_id=sid(exact_list(args, 8)[2]),
            launcher_id=source.pool,
        )

    pool, pt = await history(
        node, source.pool, decode_pool, reconstruct_economic_successor
    )
    if not isinstance(pool, GenerationPool) or (
        pool_coin is not None and pt.coin.name() != pool_coin
    ):
        raise ValueError("The pool has moved or is unsupported")

    def decode_registry(inner):
        ar = exact_list(inner.uncurry()[1], 12)
        return decode_registry_inner(
            inner,
            generation=sgt.generation,
            governance_id=sgt.governance_launcher_id,
            launcher_id=pool.registry_id,
            administrator_id=sid(ar[4]),
        )

    reg, rt = await history(
        node, pool.registry_id, decode_registry, reconstruct_registry_successor
    )
    if (
        registry_coin is not None and rt.coin.name() != registry_coin
    ) or reg.pause_mask & PauseScope.NEW_OFFERS:
        raise ValueError("The governance registry has moved or new offers are paused")
    statute = sid(pool.permanent.statutes_singleton_struct)
    st, stt = await history(
        node,
        statute,
        lambda inner: decode_initial_economic_inner(
            inner,
            generation=sgt.generation,
            registry_id=reg.launcher_id,
            governance_id=sgt.governance_launcher_id,
            launcher_id=statute,
        ),
        reconstruct_economic_successor,
    )
    if not isinstance(st, GenerationStatutes):
        raise ValueError("Missing the confirmed statutes authority")
    verify_cash_generation_authorities(
        pool, registry=reg, statutes=st, sgt=sgt, admitted_asset=source.asset
    )
    expectedmod = (
        kernel()
        if pool.config().pool_puzzle_version == 8
        else compiled("generation_pool_reserve_sale_v5")
    )
    expectedpolicy = compiled(
        "generation_available_cash_policy_v1"
        if pool.config().pool_puzzle_version == 8
        else "generation_reserve_sale_policy_v1"
    )
    if (
        pt.inner.uncurry()[0] != expectedmod
        or pool.logic_hash() != expectedpolicy.get_tree_hash()
    ):
        raise ValueError("Unsupported current cash policy")
    e = pool.economics.economics
    if (
        not e.bootstrap_complete
        or pool.economics.state_version <= 1
        or e.inventory_nav_micro_usd
        or e.proven_liabilities_micro_usd
        or e.deed_count
        or pool.economics.inventory_root != Program.to([]).get_tree_hash()
    ):
        raise ValueError(
            "Reserve must consist of settled cash with no deeds or liabilities"
        )
    vault = await vault_tip(node, source.vault, source.pool, vault_inner)
    rec = await record(node, source.cash_coin)
    cash = rec.coin
    protected = backing(sgt.generation, source.pool, source.asset)
    if (
        rec.spent_block_index
        or cash.puzzle_hash
        != construct_cat_puzzle(CAT_MOD, source.asset, protected).get_tree_hash()
    ):
        raise ValueError(
            "Cash coin is spent or does not belong to this reserve and asset"
        )
    parent = await record(node, cash.parent_coin_info)
    if parent.spent_block_index != rec.confirmed_block_index:
        raise ValueError("Unconfirmed source for the selected cash coin")
    spend = await spent(node, parent)
    m, args = program_blob(spend.puzzle_reveal).uncurry()
    th, tail, inner = exact_list(args, 3)
    if (
        m != CAT_MOD
        or th.as_atom() != CAT_MOD.get_tree_hash()
        or tail.as_atom() != source.asset
        or cash not in compute_additions_with_cost(spend, max_cost=COST)[0]
    ):
        raise ValueError("Incorrect settlement CAT lineage")
    lin = LineageProof(
        parent.coin.parent_coin_info, inner.get_tree_hash(), parent.coin.amount
    )
    gross, parts = accounting(
        assets=e.treasury_assets_micro_usd,
        total=e.total_sols_mojos,
        reserve=e.reserve_sols_mojos,
        tender=tender,
        cash=min(int(cash.amount), e.treasury_assets_micro_usd // 1000),
    )
    for c in (cash, pt.coin, rt.coin, stt.coin, vault):
        r = await record(node, c.name())
        if r.spent_block_index or r.coin != c:
            raise ValueError("A verified source changed; request a fresh quote")
    end = int(clock())
    latest = await peak(node, end)
    same = await node.get_block_record_by_height(start.height)
    if (
        end < at
        or end - at > lifetime - 15
        or latest.height < start.height
        or not same
        or same.header_hash != start.header_hash
    ):
        raise ValueError("The chain or quote changed while preparing the evidence")
    q = dict(
        generationId=hx(sgt.generation),
        vaultLauncherId=hx(source.vault),
        poolCoinId=hx(pt.coin.name()),
        cashCoinId=hx(cash.name()),
        registryCoinId=hx(rt.coin.name()),
        assetId=hx(source.asset),
        solsAssetId=hx(pool.permanent.permanent_rules.sols_tail_hash),
        destinationPuzzleHash=hx(puzzle_hash_for_p2_vault(source.vault)),
        tenderMojos=str(tender),
        grossMojos=str(gross),
        netMojos=str(parts[0]),
        feeMojos=str(sum(parts[1:])),
        expiresAt=at + lifetime,
    )
    q["quoteId"] = hx(
        sha256(
            b"SOLSLOT_NODE_QUOTE_V2\0"
            + json.dumps(q, sort_keys=True, separators=(",", ":")).encode()
        ).digest()
    )
    return matching_inputs(q, pt, cash, lin, rt), int(latest.height)
