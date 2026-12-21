"""Find exact funded claims for the reserve or a verified holder on a confirmed node.

A complete governance lineage and a current independently obtained tip are mandatory.
This is a read model for sweeping claims. It cannot admit a mixed reserve cash exit.
"""
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from chia.wallet.trading.offer import Offer
    from solslot_puzzles.generation_vault_redemption import FundedRedemptionReview

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, puzzle_for_singleton
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles.funded_redemption_v1 import FundedRedemptionAllocation, FundedRedemptionPlanV1, redemption_funding_puzzle
from solslot_puzzles.generation_governance_reader import reconstruct_governance_successor
from solslot_puzzles.generation_registry_reader import exact_list, uint
from solslot_puzzles.generation_redemptions import treasury_inner, redemption_bill, TreasuryInput
from solslot_puzzles.generation_reserve_claim import split
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST


@dataclass(frozen=True)
class _ConfirmedFunding:
    governance_tip_id: bytes32
    authorized_height: int
    plan: FundedRedemptionPlanV1
    allocation: FundedRedemptionAllocation
    treasury: TreasuryInput
    leaf: Coin


@dataclass(frozen=True)
class ConfirmedOwnerFunding(_ConfirmedFunding):
    @property
    def protected_amount(self):
        """The holder receives the entire payment. Only a pool sweep uses split()."""
        return self.allocation.payment_amount


@dataclass(frozen=True)
class ConfirmedReserveFunding(_ConfirmedFunding):
    @property
    def protected_amount(self):
        return split(self.allocation.payment_amount)[0]


async def confirmed_spend(chain, coin_id):
    record = await chain.get_coin_record_by_name(coin_id)
    if record is None or not record.spent or record.coin.name() != coin_id:
        raise ValueError("Confirmed spent input unavailable")
    spend = await chain.get_puzzle_and_solution(coin_id,record.spent_block_index)
    if (spend is None or spend.coin != record.coin or
            Program.from_bytes(bytes(spend.puzzle_reveal)).get_tree_hash() != record.coin.puzzle_hash):
        raise ValueError("Confirmed spend differs from its node record")
    return record, spend


async def read_confirmed_reserve_claims(*, chain, initial, expected_tip, pool, inventory, limit=10000):
    """All arguments must come from the same network and canonical chain view.

    'initial' is the governance launch configuration, 'expected_tip' its current Coin.
    'pool' and 'inventory' must be reconstructed from the actual pool singleton.
    Callers also check their original node peak remains canonical before acting.
    Rejection, RPC failure or incomplete history never means no funding exists.
    """
    pool.economics.validate(inventory)
    return await _read_confirmed_funding(chain=chain,initial=initial,expected_tip=expected_tip,
        pool=pool,rows={r.deed_launcher_id:r for r in inventory},limit=limit,record_type=ConfirmedReserveFunding)


@dataclass(frozen=True)
class OwnedFundingInterest:
    deed_launcher_id: bytes32
    deed_commitment: bytes32
    collection_id: bytes32
    share_ppm: int


async def read_confirmed_owner_funding(*,chain,initial,expected_tip,pool,owned,limit=10000):
    """Read permanent funding for independently established mint and owner-custody records."""
    rows={r.deed_launcher_id:r for r in owned}
    if len(rows)!=len(owned) or not all(type(r) is OwnedFundingInterest for r in owned):
        raise ValueError("Duplicate or invalid current-holder input")
    return await _read_confirmed_funding(chain=chain,initial=initial,expected_tip=expected_tip,
        pool=pool,rows=rows,limit=limit,record_type=ConfirmedOwnerFunding)


async def _read_confirmed_funding(*,chain,initial,expected_tip,pool,rows,limit,record_type):
    if (type(limit) is not int or not 1<=limit<=100000 or pool.cash_asset is None or
            initial.sgt.governance_launcher_id != pool.governance_id or initial.registry_id!=pool.registry_id or
            initial.sgt.generation != pool.generation):
        raise ValueError('Reserve funding requires an identified generation and bounded complete replay')
    collections={r.collection_id for r in rows.values()}
    authority=pool.governance_id
    rec,sp=await confirmed_spend(chain,authority)
    if rec.coin.puzzle_hash!=SINGLETON_LAUNCHER_HASH or rec.coin.amount!=1:
        raise ValueError('Governance was not launched by the standard singleton launcher')
    coin=Coin(authority,puzzle_for_singleton(authority,initial.inner()).get_tree_hash(),uint64(1))
    additions,_=compute_additions_with_cost(sp,max_cost=MAX_NATIVE_COST)
    if [o for o in additions if o.amount%2] != [coin]:
        raise ValueError('Governance genesis does not match its actual launch')
    found={};state=initial
    for _ in range(limit):
        record=await chain.get_coin_record_by_name(coin.name())
        if record is None or record.coin!=coin:
            raise ValueError('Incomplete governance history')
        if not record.spent:
            if coin!=expected_tip:raise ValueError('Governance tip changed')
            return tuple(found[key] for key in sorted(found))
        rec,sp=await confirmed_spend(chain,coin.name())
        transition=reconstruct_governance_successor(sp,state)
        if transition.action=='EXECUTE':
            _,_,ins=exact_list(Program.from_bytes(bytes(sp.solution)),3)
            _,_,args=exact_list(ins,3)
            values=list(args.as_iter());bill=values[1]
            exact_list(args,6 if state.reserve_status and bill.first().as_atom()==b'FUND_REDEMPTION' else 5)
            if bill.first().as_atom()==b'FUND_REDEMPTION':
                _,source_parent,coll,settled,asset,total,allocs,launch_ph,source_id=exact_list(bill,9)
                coll=bytes32(coll.as_atom())
                if coll in collections:
                    asset=bytes32(asset.as_atom()); launcher=bytes32(launch_ph.as_atom())
                    if asset!=pool.cash_asset or launcher!=pool.permanent.deed_launcher_puzzle_hash:
                        raise ValueError('Held collection was funded from another settlement asset or deed program')
                    parsed=[]
                    for row in allocs.as_iter():
                        i,c,s,a=exact_list(row,4)
                        parsed.append(FundedRedemptionAllocation(bytes32(i.as_atom()),bytes32(c.as_atom()),uint(s),uint(a)))
                    plan=FundedRedemptionPlanV1(coll,bytes32(settled.as_atom()),asset,uint(total),tuple(parsed)).validate()
                    source=Coin(bytes32(source_parent.as_atom()),construct_cat_puzzle(CAT_MOD,asset,treasury_inner(state,asset,launcher)).get_tree_hash(),uint64(plan.total_payment_amount))
                    if source.name()!=source_id.as_atom():raise ValueError('Unexpected treasury identity in governance record')
                    treasury_record,ts=await confirmed_spend(chain,source.name())
                    if treasury_record.coin!=source or treasury_record.spent_block_index!=rec.spent_block_index:
                        raise ValueError('Funding not confirmed with its governance authorisation')
                    _,par=await confirmed_spend(chain,source.parent_coin_info)
                    src=TreasuryInput(source,par)
                    if redemption_bill(state,src,plan,launcher)!=bill:raise ValueError('Noncanonical funding schedule')
                    actual,_=compute_additions_with_cost(ts,max_cost=MAX_NATIVE_COST)
                    expected={a.deed_launcher_id:Coin(source.name(),redemption_funding_puzzle(payment_asset_id=asset,
                        collection_id=coll,settlement_id=plan.settlement_id,allocation=a,deed_launcher_puzzle_hash=launcher).get_tree_hash(),uint64(a.payment_amount)) for a in parsed}
                    if sorted(actual,key=lambda o:o.name())!=sorted(expected.values(),key=lambda o:o.name()):
                        raise ValueError('Treasury output set differs from ratified schedule')
                    for row in (r for r in rows.values() if r.collection_id==coll):
                        matches=[a for a in parsed if a.deed_launcher_id==row.deed_launcher_id]
                        if len(matches)!=1 or (matches[0].deed_commitment,matches[0].share_ppm)!=(row.deed_commitment,row.share_ppm):
                            raise ValueError('Funded schedule does not match a held deed')
                        a=matches[0]; leaf=expected[a.deed_launcher_id]
                        actual_leaf=await chain.get_coin_record_by_name(leaf.name())
                        if (a.deed_launcher_id in found or actual_leaf is None or actual_leaf.coin!=leaf or
                                actual_leaf.spent or actual_leaf.confirmed_block_index!=rec.spent_block_index):
                            raise ValueError('Funded reserve leaf missing, spent or ambiguous')
                        found[a.deed_launcher_id]=record_type(expected_tip.name(),int(rec.spent_block_index),plan,a,src,leaf)
        coin=transition.successor;state=transition.after
    raise ValueError('Complete governance history not available within replay bound')


@dataclass(frozen=True)
class OwnerClaimReview:
    """Unsigned review for one confirmed SmartDeed. No swap or reserve sweep."""
    funding: ConfirmedOwnerFunding
    payment_destination: bytes32
    review: "FundedRedemptionReview"
    funding_offer: "Offer"


async def review_confirmed_owner_claim(*, chain, initial, expected_tip, pool, vault, deed,
                                       interest, payment_destination, network, limit=10000):
    """Discover an owner's full claim from an independently anchored node and mint record.

    The caller authenticates network, launch, original deed interest and peak. Recheck
    those and all inputs at use. RPC errors or an incomplete replay never mean paid.
    New sale eligibility, valuation, pool liquidity and current quotes are irrelevant.
    """
    from chia.wallet.lineage_proof import LineageProof
    from solslot_puzzles.funded_redemption_v1 import build_permanent_redemption_offer
    from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
    from solslot_puzzles.generation_transactions import SingletonTip
    from solslot_puzzles.generation_vault_redemption import review_funded_redemption
    from solslot_puzzles.vault_driver import puzzle_for_p2_vault

    if (not isinstance(deed, HeldSmartDeedTip) or not isinstance(vault, SingletonTip)
            or type(interest) is not OwnedFundingInterest or deed.launcher_id != interest.deed_launcher_id
            or deed.mint_launcher_id != initial.mint_id
            or deed.launcher_puzzle.get_tree_hash() != pool.permanent.deed_launcher_puzzle_hash
            or deed.inner != puzzle_for_p2_vault(vault.launcher_id)):
        raise ValueError('claim must match the issued deed in the current owner vault')
    vault.validate()
    deed.validate()
    matches = await read_confirmed_owner_funding(chain=chain, initial=initial, expected_tip=expected_tip,
                                                pool=pool, owned=(interest,), limit=limit)
    if len(matches) != 1:
        raise ValueError('one confirmed unspent owner payment is required')
    funding = matches[0]
    source = funding.treasury.coin
    inner = treasury_inner(initial, funding.plan.payment_asset_id, deed.launcher_puzzle.get_tree_hash())
    lineage = LineageProof(source.parent_coin_info, inner.get_tree_hash(), source.amount)
    offer, _ = build_permanent_redemption_offer(
        funding_coin=funding.leaf, funding_lineage_proof=lineage, plan=funding.plan,
        allocation=funding.allocation, deed_singleton_struct=deed.structure)
    review = review_funded_redemption(
        vault=vault, deed=deed, leaf_coin=funding.leaf, plan=funding.plan, allocation=funding.allocation,
        payment_destination=payment_destination, network=network)
    for coin in (vault.coin, deed.coin, funding.leaf, expected_tip):
        record = await chain.get_coin_record_by_name(coin.name())
        if record is None or record.coin != coin or record.spent:
            raise ValueError('confirmed claim inputs changed during review')
    return OwnerClaimReview(funding, payment_destination, review, offer)


async def prepare_confirmed_reserve_collection(*,chain,initial,governance,governance_tip,
        pool,pool_tip,inventory,deed,limit=10000):
    """Rebuild the unspent custody and funded CAT input on the same node. Does not submit."""
    pool_tip.validate();governance_tip.validate();deed.validate()
    if (pool_tip.inner!=pool.inner() or pool_tip.launcher_id!=pool.launcher_id or
        governance_tip.inner!=governance.inner() or governance_tip.launcher_id!=pool.governance_id):
        raise ValueError('Pool or governance snapshot does not match its confirmed identity')
    for coin in (pool_tip.coin,deed.coin):
        cr=await chain.get_coin_record_by_name(coin.name())
        if cr is None or cr.spent or cr.coin!=coin:
            raise ValueError('Reserve custody or pool tip has already changed')
    found=await read_confirmed_reserve_claims(chain=chain,initial=initial,expected_tip=governance_tip.coin,
        pool=pool,inventory=inventory,limit=limit)
    matches=[f for f in found if f.allocation.deed_launcher_id==deed.launcher_id]
    if len(matches)!=1:raise ValueError('No unique confirmed funding for the held deed')
    return _prepare_sweep(pool_tip, deed, inventory, governance, matches[0])


def _prepare_sweep(pool_tip, deed, inventory, governance, x):
    from chia.wallet.lineage_proof import LineageProof
    from solslot_puzzles.generation_reserve_claim import prepare

    t=x.treasury.coin
    inner=treasury_inner(governance,x.plan.payment_asset_id,deed.launcher_puzzle.get_tree_hash())
    return prepare(pool=pool_tip,deed=deed,inventory=[r.as_program_value() for r in inventory],
        governance=governance,treasury_coin=t,funding_coin=x.leaf,
        funding_lineage=LineageProof(t.parent_coin_info,inner.get_tree_hash(),t.amount),
        plan=x.plan,allocation=x.allocation)


async def prepare_next_reserve_retirement(*, chain, initial, governance, governance_tip,
                                          pool, pool_tip, inventory, collection_id, limit=10000):
    """Select one funded pool deed in launcher order. Re-read after each confirmation.

    Never infer pool ownership from a mint list, a missing owner, or a funding leaf.
    There is no signing, dispatch or payment for an unplaced primary inventory coin.
    """
    from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
    from solslot_puzzles.generation_reserve_claim import custody_inner

    pool_tip.validate()
    governance_tip.validate()
    if (pool_tip.inner != pool.inner() or pool_tip.launcher_id != pool.launcher_id
            or governance_tip.inner != governance.inner() or governance_tip.launcher_id != pool.governance_id
            or governance.mint_id != initial.mint_id):
        raise ValueError('reserve snapshot differs from confirmed pool or governance')
    inventory = tuple(inventory)
    pool_record = await chain.get_coin_record_by_name(pool_tip.coin.name())
    if pool_record is None or pool_record.coin != pool_tip.coin or pool_record.spent:
        raise ValueError('confirmed pool has changed')
    claims = await read_confirmed_reserve_claims(
        chain=chain, initial=initial, expected_tip=governance_tip.coin, pool=pool, inventory=inventory, limit=limit)
    selected = next((x for x in claims if x.plan.collection_id == collection_id), None)
    if selected is None:
        return None

    row, = (r for r in inventory if r.deed_launcher_id == selected.allocation.deed_launcher_id)
    current = await chain.get_coin_record_by_name(row.custody_coin_id)
    if current is None or current.spent or current.coin.name() != row.custody_coin_id:
        raise ValueError('reserve deed is no longer in custody')
    prior, parent = await confirmed_spend(chain, current.coin.parent_coin_info)
    if prior.spent_block_index != current.confirmed_block_index:
        raise ValueError('reserve custody height mismatch')
    deed = HeldSmartDeedTip(initial.mint_id, row.deed_launcher_id,
                            custody_inner(pool.launcher_id, row.deed_commitment), current.coin, parent).validate()
    result = _prepare_sweep(pool_tip, deed, inventory, governance, selected)
    for coin in (pool_tip.coin, governance_tip.coin, deed.coin, selected.leaf):
        record = await chain.get_coin_record_by_name(coin.name())
        if record is None or record.coin != coin or record.spent:
            raise ValueError('confirmed reserve inputs changed during review')
    return result
