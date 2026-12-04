"""Private fresh-generation candidate for a governed, funded, reserve-owned SmartDeed.
No network client, material signing keys, change to an existing generation, or broadcast.
"""
from dataclasses import dataclass
from pathlib import Path

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD_HASH, SINGLETON_LAUNCHER_HASH
from solslot_puzzles.native_offer_file import aggregate_offers
from chia.wallet.trading.offer import Offer, NotarizedPayment, OFFER_MOD_HASH
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.funded_redemption_v1 import build_permanent_redemption_offer
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.generation_redemptions import treasury_inner
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_transactions import SingletonTip

ACTION = b'CLAIM_FUNDED_RESERVE'
DOMAIN = b'SOLSLOT_RESERVE_CLAIM_V1'

def compiled_kernel():
    file = Path(__file__).with_name('generation_pool_available_cash_v4.clsp.hex')
    return Program.from_bytes(bytes.fromhex(file.read_text().strip()))

def fields(program, count):
    values = list(program.as_iter())
    if len(values) != count or Program.to(values) != program:
        raise ValueError('Noncanonical list or unexpected number of fields')
    return values

def digest(value):
    return Program.to(value).get_tree_hash()

def split(gross):
    if type(gross) is not int or not 0 < gross < 2**64:
        raise ValueError('A positive uint64 funded amount is required')
    rewards = gross * 30 // 10_000
    revenue = gross * 70 // 10_000
    return gross-rewards-revenue, rewards, revenue

def custody_inner(pool_id, commitment):
    mod=load_puzzle('p2_pool_v2.clsp')
    return mod.curry(mod.get_tree_hash(), SINGLETON_MOD_HASH, pool_id, SINGLETON_LAUNCHER_HASH, commitment)

@dataclass(frozen=True)
class ReserveClaim:
    bundle: SpendBundle
    next_pool: SingletonTip
    allocation: int
    # Protected backing, SGT rewards, and company revenue, respectively
    amounts: tuple[int,int,int]
    destinations: tuple
    payments: tuple
    funding_offer: Offer
    matched_offer: Offer

def prepare(*, pool: SingletonTip, deed: HeldSmartDeedTip, inventory, governance,
            treasury_coin, funding_coin, funding_lineage, plan, allocation) -> ReserveClaim:
    pool.validate(); deed.validate(); plan.validate(); allocation.validate()
    kernel, bound = pool.inner.uncurry()
    if kernel not in (compiled_kernel(),load_puzzle('generation_pool_reserve_sale_v5.clsp'),load_puzzle('generation_pool_mainnet_reserve_sale_candidate.clsp')):
        raise ValueError('This pool has no funded reserve claim; its existing custody is unchanged')
    args = fields(bound,8)
    if args[0].as_atom() != kernel.get_tree_hash():
        raise ValueError('Pool has an inconsistent kernel binding')
    state=fields(args[7],13)
    mine, statutes, market = state[:3]
    stat=fields(statutes,12); m=fields(market,8)
    if (mine != singleton_struct(pool.launcher_id)
            or stat[2] != singleton_struct(governance.sgt.governance_launcher_id)
            or stat[10].as_atom()!=plan.payment_asset_id
            or m[5].as_atom()!=deed.launcher_puzzle.get_tree_hash()
            or m[4].as_atom()!=load_puzzle('p2_pool_v2.clsp').get_tree_hash()
            or plan.collection_id == bytes32.zeros):
        raise ValueError('Wrong generation, governance, settlement asset or deed launcher')
    if treasury_coin.amount!=plan.total_payment_amount or funding_coin.parent_coin_info!=treasury_coin.name():
        raise ValueError('Funding leaf is not the child of the reviewed treasury')
    inner=treasury_inner(governance, plan.payment_asset_id, deed.launcher_puzzle.get_tree_hash())
    if treasury_coin.puzzle_hash!=construct_cat_puzzle(CAT_MOD,plan.payment_asset_id,inner).get_tree_hash():
        raise ValueError('Treasury is not bound to the pool governance and payment asset')
    if deed.launcher_id!=allocation.deed_launcher_id or deed.inner!=custody_inner(pool.launcher_id,allocation.deed_commitment):
        raise ValueError('SmartDeed is not held by the reserve with these terms')
    rows=[fields(Program.to(row),9) for row in inventory]
    if digest(rows) != state[4].as_atom() or sum(row[5].as_int() for row in rows)!=state[6].as_int() or len(rows)!=state[9].as_int():
        raise ValueError('Inventory differs from confirmed pool state')
    selected=[r for r in rows if r[0].as_atom()==deed.launcher_id]
    if len(selected)!=1:
        raise ValueError('This deed is absent or duplicated in the reserve')
    row=selected[0]
    if (row[1].as_atom()!=deed.coin.name() or row[2].as_atom()!=allocation.deed_commitment
            or row[3].as_atom()!=plan.collection_id or row[4].as_int()!=allocation.share_ppm
            or row[8].as_int()!=1 or allocation not in plan.allocations):
        raise ValueError('Funded allocation differs from the registered deed')
    maker,_=build_permanent_redemption_offer(funding_coin=funding_coin,funding_lineage_proof=funding_lineage,
        plan=plan,allocation=allocation,deed_singleton_struct=deed.structure)
    amounts=split(allocation.payment_amount)
    dests=tuple(bytes32(x.as_atom()) for x in (stat[7],stat[11],stat[9]))
    if bytes32.zeros in dests or len(set(dests))!=3:
        raise ValueError('Backing, rewards and revenue must have distinct custody')
    nonce=digest([DOMAIN,pool.coin.name(),deed.coin.name(),funding_coin.name()])
    payments=tuple(NotarizedPayment(dest,uint64(amt),[dest,plan.settlement_id,deed.launcher_id],nonce=nonce)
        for dest,amt in zip(dests,amounts,strict=True) if amt)
    params=[rows,deed.launcher_id,deed.coin.parent_coin_info,plan.settlement_id,
            treasury_coin.parent_coin_info,int(treasury_coin.amount),allocation.payment_amount]
    spend=pool.spend(Program.to([pool.coin.name(),pool.inner.get_tree_hash(),1,ACTION,params,[],[]]))
    custody=deed.spend(Program.to([pool.inner.get_tree_hash(),pool.coin.name(),deed.coin.name(),
                                   deed.launcher_id,1,OFFER_MOD_HASH]))
    taker=Offer({plan.payment_asset_id:list(payments)},SpendBundle([spend,custody],G2Element()),maker.driver_dict)
    deal=aggregate_offers([maker,taker])
    if not deal.is_valid() or deal.fees()!=0:
        raise ValueError('Funded reserve exchange does not balance')
    bundle=deal.to_valid_spend()
    next_state=list(state)
    next_state[4]=digest([r for r in rows if r is not row])
    next_state[6]=state[6].as_int()-row[5].as_int()
    next_state[7]=state[7].as_int()+amounts[0]*1000
    next_state[9]=state[9].as_int()-1
    next_state[12]=state[12].as_int()+1
    next_inner=kernel.curry(*args[:7],next_state)
    return ReserveClaim(bundle,pool.advanced(spend,next_inner),allocation.payment_amount,amounts,dests,payments,maker,deal)
