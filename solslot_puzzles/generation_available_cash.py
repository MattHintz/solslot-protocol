"""Settle an original SOLS offer for protected reserve cash. Historical pools require all-cash backing.
The mainnet candidate prices the tender from its confirmed net value and protects cash for liabilities.
"""
from dataclasses import dataclass
from pathlib import Path
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from solslot_puzzles.native_offer_file import aggregate_offers
from chia.wallet.trading.offer import Offer, NotarizedPayment, OFFER_MOD_HASH
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles.generation_registry import Component, PauseScope, inner_solution, singleton_struct
from solslot_puzzles.generation_registry_reader import decode_registry_inner
from solslot_puzzles.generation_reserve_claim import fields,digest,split
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.generation_transactions import SingletonTip

def compiled(stem):
    return Program.from_bytes(bytes.fromhex(Path(__file__).with_name(stem+'.clsp.hex').read_text().strip()))

def kernel():
    return compiled('generation_pool_available_cash_v4')

def backing(gen,pool_id,asset):
    mod=compiled('generation_claim_cash_custody_v1')
    return mod.curry(mod.get_tree_hash(),gen,singleton_struct(pool_id),asset)

def accounting(*, assets, total, reserve, tender, cash, nav=0, liabilities=0, count=0):
    if any(type(x) is not int or not 0<=x<2**64 for x in (assets,total,reserve,tender,cash,nav,liabilities,count)):
        raise ValueError('Expected whole unsigned 64-bit accounting values')
    if assets%1000 or not 0<tender<=total-reserve or (not count and nav) or (count and tender==total-reserve):
        raise ValueError('Invalid available backing or circulating supply')
    net = nav + assets - liabilities
    gross = tender * net // (1000 * (total - reserve))
    if not 0 < gross <= min(cash, (assets - liabilities) // 1000):
        raise ValueError('Insufficient available cash for this whole offer')
    return gross,split(gross)

@dataclass(frozen=True)
class CashExit:
    bundle: SpendBundle
    next_pool: SingletonTip
    gross: int
    amounts: tuple[int,int,int]
    destination: bytes32
    tender: int
    matched_offer: Offer
    next_registry: SingletonTip

def cash_permission(pool, registry_tip, mod, args, stat, terms):
    """Build the registry self-transition. No company or holder signature here."""
    if not isinstance(registry_tip,SingletonTip):
        raise ValueError('The currently confirmed registry tip is required')
    registry_tip.validate()
    if args[2]!=singleton_struct(registry_tip.launcher_id):
        raise ValueError('Pool is bound to a different registry')
    registry_args=fields(registry_tip.inner.uncurry()[1],12)
    gen=bytes32(args[1].as_atom())
    registry=decode_registry_inner(registry_tip.inner,generation=gen,launcher_id=registry_tip.launcher_id,
        governance_id=bytes32(stat[2].rest().first().as_atom()),
        administrator_id=bytes32(registry_args[4].rest().first().as_atom()))
    component=Component(bytes32(args[3].as_atom()),pool.launcher_id,mod.get_tree_hash(),
        bytes32(args[4].as_atom()),args[5].as_int(),args[6].as_int())
    if component not in registry.components:
        raise ValueError('Cash pool is not a registered component at this version')
    scope=int(PauseScope.NEW_OFFERS)
    if registry.pause_mask & scope:
        raise ValueError('New offers are paused by the registry')
    pool_id=pool.coin.name()
    operation=digest([b'SOLSLOT_CASH_EXIT_PERMISSION_V1',gen,pool_id,terms])
    return registry_tip.spend(inner_solution('AUTHORIZE_NEW',registry_tip.coin,
        [scope,pool.coin.puzzle_hash,operation,[b'SOLS_FOR_AVAILABLE_CASH',pool_id]]))

def prepare_cash_exit(*,pool,registry_tip,cash,cash_lineage,original,expires,policy):
    pool.validate()
    mod,bound=pool.inner.uncurry()
    if mod not in (kernel(),compiled('generation_pool_reserve_sale_v5'),compiled('generation_pool_mainnet_reserve_sale_candidate')):
        raise ValueError('No available-cash exit on this pool')
    args=fields(bound,8)
    if policy.get_tree_hash()!=args[4].as_atom() or policy.run(Program.to([b'CASH_EXIT',b'AVAILABLE_CASH'])).as_int()!=1:
        raise ValueError('The current pool policy must approve available-cash exits')
    state=fields(args[7],13)
    mine,stat,market=state[0],fields(state[1],12),fields(state[2],8)
    if mine!=singleton_struct(pool.launcher_id):
        raise ValueError('Different reserve singleton')
    mixed = mod == compiled('generation_pool_mainnet_reserve_sale_candidate')
    empty = state[4].as_atom() == digest([])
    count = state[9].as_int()
    if empty != (count == 0):
        raise ValueError('The inventory root differs from the reserve count')
    if not mixed and (not empty or any(state[ix].as_int() for ix in (6,8,9))):
        raise ValueError('Only all-cash reserves without liabilities are supported in this proof')
    if type(expires) is not int or not 0<expires<2**64:
        raise ValueError('Invalid expiry')
    gen=bytes32(args[1].as_atom()); asset=bytes32(stat[10].as_atom()); sols=bytes32(stat[5].as_atom())
    protected=backing(gen,pool.launcher_id,asset)
    if (stat[7].as_atom()!=protected.get_tree_hash() or cash.puzzle_hash!=construct_cat_puzzle(CAT_MOD,asset,protected).get_tree_hash()):
        raise ValueError('Cash must be in protected custody for this exact pool and asset')
    offered=original.get_offered_amounts()
    if set(offered)!={sols} or set(original.requested_payments)!={asset} or len(original.requested_payments[asset])!=1:
        raise ValueError('Offer must tender only the bound SOLS asset and request one exact cash payment')
    if original.driver_dict!={k:chia_cat_driver(k) for k in (sols,asset)}:
        raise ValueError('Wrong CAT drivers')
    tender=int(offered[sols]); gp=original.requested_payments[asset][0]
    gross,parts=accounting(assets=state[7].as_int(),total=state[10].as_int(),reserve=state[11].as_int(),tender=tender,cash=int(cash.amount),nav=state[6].as_int(),liabilities=state[8].as_int(),count=count)
    dest=gp.puzzle_hash
    if gp.amount!=parts[0] or not dest or dest==bytes32.zeros or gp.memos!=[dest]:
        raise ValueError('Quoted amount or requested payment differs from the original offer')
    op=[cash.parent_coin_info,int(cash.amount),tender,dest,int(gp.amount),gp.nonce,expires]
    permission=cash_permission(pool,registry_tip,mod,args,stat,op)
    pool_spend=pool.spend(Program.to([pool.coin.name(),pool.inner.get_tree_hash(),1,b'SOLS_FOR_AVAILABLE_CASH',op,policy,registry_tip.inner.get_tree_hash()]))
    cash_spend=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(cash,asset,protected,
        Program.to([cash.name(),int(cash.amount),pool.inner.get_tree_hash(),pool.coin.name(),gross]),lineage_proof=cash_lineage)])
    reserve_dest=bytes32(market[6].as_atom())
    sols_nonce=digest([b'SOLSLOT_CASH_SOLS_V1',pool.coin.name(),cash.name()])
    fees_nonce=digest([b'SOLSLOT_CASH_FEES_V1',pool.coin.name(),cash.name()])
    pays={sols:[NotarizedPayment(reserve_dest,uint64(tender),[reserve_dest],nonce=sols_nonce)]}
    fee_payments=[NotarizedPayment(d,uint64(amt),[d],nonce=fees_nonce)
                  for d,amt in zip((bytes32(stat[11].as_atom()),bytes32(stat[9].as_atom())),parts[1:],strict=True) if amt]
    if fee_payments:
        pays[asset]=fee_payments
    taker=Offer(pays,SpendBundle([pool_spend,permission,*cash_spend.coin_spends],G2Element()),original.driver_dict)
    aggregate=aggregate_offers([original,taker])
    if not aggregate.is_valid():
        raise ValueError('Offer does not settle exactly')
    bundle=aggregate.to_valid_spend()
    next_state=list(state)
    next_state[7]=state[7].as_int()-gross*1000
    next_state[11]=state[11].as_int()+tender
    next_state[12]=state[12].as_int()+1
    return CashExit(bundle,pool.advanced(pool_spend,mod.curry(*args[:7],next_state)),gross,parts,dest,tender,aggregate,registry_tip.advanced(permission,registry_tip.inner))
