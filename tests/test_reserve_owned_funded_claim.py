"""Private Chia consensus proof. Test CAT, simulated sale settlement and synthetic holders.
An admitted inventory snapshot is supplied at fresh pool launch. The deposit/resale
is covered separately. Every UTXO here originates inside Chia SpendSim.
"""
from dataclasses import replace
import json
import os
from pathlib import Path

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.cat_wallet.cat_utils import CAT_MOD,construct_cat_puzzle
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (SINGLETON_MOD,SINGLETON_MOD_HASH,SINGLETON_LAUNCHER_HASH,launch_conditions_and_coinsol)
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.funded_redemption_v1 import FundedRedemptionAllocation as Allocation
from solslot_puzzles.generation_redemptions import fund_redemption,redemption_bill
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_reserve_claim import compiled_kernel,prepare,split,digest,custody_inner
from solslot_puzzles.generation_revenue import CompanyRevenue
from solslot_puzzles.generation_rewards import RewardCustody
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from tests.test_generation_governance_native import generation,push
from tests.test_generation_redemptions_native import treasury,ratified,tip
from tests.test_generation_registry_native import b32
from tests import reserve_cash_offer_fixture as cash_fixture

@pytest.mark.parametrize('n,expected',[(1,(1,0,0)),(99,(99,0,0)),(100,(100,0,0)),(1000,(990,3,7)),(870_000,(861300,2610,6090)),(1000001,(990001,3000,7000))])
def test_fees_and_dust(n,expected):
    assert split(n)==expected and sum(expected)==n

@pytest.mark.asyncio
@pytest.mark.parametrize(('cash_exit','alloc'),[(False,870_000),(False,600_000),(False,1),(True,870_000)],ids=['preserve-liabilities','below-book-value','one-smallest-unit','cash-exit'])
async def test_funded_reserve_claim_consensus(generation,cash_exit,alloc):
    c=generation
    source, plan, old_deed=await treasury(c,count=1)
    acs=Program.to(1); chain=c['client']
    await c['sim'].farm_block(acs.get_tree_hash())
    origins=await chain.get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False)
    origin=next(rec.coin for rec in origins if rec.coin.amount>10)
    holder=await cash_fixture.issue_holder_asset(c,exclude=origin) if cash_exit else None
    pool_id=Coin(origin.name(),SINGLETON_LAUNCHER_HASH,1).name()
    gen=c['bindings'].generation; gov=c['gov_coin'].launcher; admin=c['admin_coin'].launcher
    # Multiple funded leaves; this pool owns only one of them. It must not consume the other.
    deed_id=old_deed.launcher; asset=plan.payment_asset_id
    share=870_000
    commitment=deed_metadata_commitment(deed_id,750_000,1,b32(113),plan.collection_id,share)
    rows=sorted([Allocation(deed_id,commitment,share,alloc),Allocation(b32(253),b32(47),1_000_000-share,plan.total_payment_amount-alloc)],key=lambda x:x.deed_launcher_id)
    plan=replace(plan,allocations=tuple(rows)); a=next(x for x in rows if x.deed_launcher_id==deed_id)
    escrow=custody_inner(pool_id,commitment)
    deposit=old_deed.spend(Program.to([[51,escrow.get_tree_hash(),1]]))
    await push(c,[deposit])
    cust=Coin(old_deed.coin.name(),SINGLETON_MOD.curry(old_deed.structure,escrow).get_tree_hash(),1)
    deed=HeldSmartDeedTip(admin,deed_id,escrow,cust,deposit).validate()
    company=CompanyRevenue(gen,admin).inner().get_tree_hash()
    stat_id=b32(65)
    reward=RewardCustody(c['bindings'],stat_id,asset).inner().get_tree_hash()
    from solslot_puzzles.generation_available_cash import compiled,backing as cash_backing
    kernel=compiled_kernel()
    backing=cash_backing(gen,pool_id,asset).get_tree_hash()
    policy=compiled('generation_available_cash_policy_v1').get_tree_hash() if cash_exit else load_puzzle('generation_pool_logic_v2.clsp').get_tree_hash()
    stat=[b32(50),singleton_struct(stat_id),singleton_struct(gov),c['bindings'].tail_hash,
          100_000,holder['asset'] if cash_exit else b32(52),b32(53),backing,gen,company,asset,reward]
    sols_custody=load_puzzle('generation_sols_reserve_v1.clsp')
    token_destination=sols_custody.curry(sols_custody.get_tree_hash(),gen,singleton_struct(c['registry_coin'].launcher),
        singleton_struct(pool_id),b32(13),kernel.get_tree_hash(),CAT_MOD.get_tree_hash(),
        load_puzzle('generation_sols_tail_v1.clsp').get_tree_hash(),OFFER_MOD_HASH).get_tree_hash()
    market=[CAT_MOD.get_tree_hash(),OFFER_MOD_HASH,load_puzzle('p2_vault.clsp').get_tree_hash(),b32(55),
            load_puzzle('p2_pool_v2.clsp').get_tree_hash(),c['deed_launcher_ph'],token_destination,b32(59)]
    record=[deed_id,cust.name(),commitment,plan.collection_id,share,750_000_000,1,4_102_444_800,1]
    inventory=[record]; existing_cash=19000; liabilities=5000; sols=270271; reserve_sols=1
    if cash_exit: existing_cash,liabilities,sols=0,0,90_001
    state=[singleton_struct(pool_id),stat,market,load_puzzle('generation_sols_eve_v1.clsp').get_tree_hash(),
           digest(inventory),1,record[5],existing_cash,liabilities,1,sols,reserve_sols,3]
    args=[kernel.get_tree_hash(),gen,singleton_struct(c['registry_coin'].launcher),b32(13),policy,1,1]
    inner=kernel.curry(*args,state)
    conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    conditions.append(Program.to([51,acs.get_tree_hash(),int(origin.amount)-1]))
    await push(c,[make_spend(origin,acs,Program.to(conditions)),launch])
    pool=SingletonTip(pool_id,inner,Coin(pool_id,SINGLETON_MOD.curry(singleton_struct(pool_id),inner).get_tree_hash(),1),launch).validate()
    # Actual governance approval and actual native funding transaction after the synthetic CAT issuance.
    bill=redemption_bill(c['gov'],source,plan,c['deed_launcher_ph'])
    proposal=await ratified(c,bill)
    funded=fund_redemption(c['gov'],tip(c['gov_coin']),c['registry'],tip(c['registry_coin']),proposal,source,plan,c['deed_launcher_ph'])
    await push(c,list(funded.operation.spends))
    leaf=funded.funded.leaf_coins[rows.index(a)]; sibling=funded.funded.leaf_coins[1-rows.index(a)]
    kwargs=dict(pool=pool,deed=deed,inventory=inventory,governance=c['gov'],treasury_coin=source.coin,
                funding_coin=leaf,funding_lineage=funded.funded.leaf_lineage_proof,plan=plan,allocation=a)
    claim=prepare(**kwargs); b=claim.bundle
    spends=list(b.coin_spends)
    assert len(spends)==5 and not any(s.coin.name()==sibling.name() for s in spends)
    async def reject(cs):
        st,err=await chain.push_tx(SpendBundle(cs,G2Element()))
        assert st==Status.FAILED,(st,err)
    # All five inputs, including ephemeral CAT and singleton settlement, are necessary.
    for i in range(len(spends)):
        await reject(spends[:i]+spends[i+1:])
    # Verify that native offer payout changes (+/- one, conserved) cannot settle.
    from chia.wallet.trading.offer import Offer
    from solslot_puzzles.funded_redemption_v1 import build_permanent_redemption_offer
    maker,_=build_permanent_redemption_offer(funding_coin=leaf,funding_lineage_proof=funded.funded.leaf_lineage_proof,
        plan=plan,allocation=a,deed_singleton_struct=deed.structure)
    ps=[s for s in spends if s.coin in (cust,pool.coin)]
    for edit in (('one-unit','redirect') if len(claim.payments)==3 else ('redirect',)):
        payments=list(claim.payments)
        if edit=='one-unit':
            payments[0]=replace(payments[0],amount=uint64(payments[0].amount-1))
            payments[2]=replace(payments[2],amount=uint64(payments[2].amount+1))
        else:
            payments[0]=replace(payments[0],puzzle_hash=company)
        wrong=Offer({asset:payments},SpendBundle(ps,G2Element()),maker.driver_dict)
        await reject(list(Offer.aggregate([maker,wrong]).to_valid_spend().coin_spends))
    # Mutate only what is presented to the kernel, holding the original inputs/outputs fixed.
    canonical=[inventory,deed_id,cust.parent_coin_info,plan.settlement_id,source.coin.parent_coin_info,int(source.coin.amount),alloc]
    for field,value in [(0,[]),(1,b32(22)),(2,b32(23)),(3,b32(24)),(4,b32(25)),(5,int(source.coin.amount)-1),(6,alloc-1)]:
        alt=canonical.copy();alt[field]=value
        bad=pool.spend(Program.to([pool.coin.name(),inner.get_tree_hash(),1,b'CLAIM_FUNDED_RESERVE',alt,[],[]]))
        await reject([bad if s.coin==pool.coin else s for s in spends])
    # No test-local rejection may have reserved or consumed good funds.
    for coin in (leaf,cust,pool.coin,sibling):
        assert not (await chain.get_coin_record_by_name(coin.name())).spent
    await push(c,spends)
    assert (await chain.get_coin_record_by_name(leaf.name())).spent
    assert (await chain.get_coin_record_by_name(cust.name())).spent
    assert not (await chain.get_coin_record_by_name(sibling.name())).spent
    successor=claim.next_pool
    assert not (await chain.get_coin_record_by_name(successor.coin.name())).spent
    funding_offer=Coin(leaf.name(),construct_cat_puzzle(CAT_MOD,asset,OFFER_MOD_HASH).get_tree_hash_precalc(OFFER_MOD_HASH),alloc)
    proof=[]
    for d,amt in zip(claim.destinations,claim.amounts,strict=True):
        coin=Coin(funding_offer.name(),construct_cat_puzzle(CAT_MOD,asset,d).get_tree_hash_precalc(d),amt)
        if amt==0:
            assert coin not in b.additions()
            continue
        row=await chain.get_coin_record_by_name(coin.name())
        assert row and not row.spent and coin in b.additions()
        proof.append(dict(amount=amt,coin=coin.name().hex()))
    # Burn sink is a HASH of zero, not a program whose tree hash is the atom of 32 zero bytes.
    from chia.wallet.util.curry_and_treehash import calculate_hash_of_quoted_mod_hash, curry_and_treehash
    terminal_ph=curry_and_treehash(calculate_hash_of_quoted_mod_hash(SINGLETON_MOD_HASH),deed.structure.get_tree_hash(),bytes32.zeros)
    [terminal]=[coin for coin in b.additions() if coin.puzzle_hash==terminal_ph and coin.amount==1]
    assert not (await chain.get_coin_record_by_name(terminal.name())).spent
    vals=list(list(successor.inner.uncurry()[1].as_iter())[-1].as_iter())
    assert vals[4].as_atom()==digest([]) and [v.as_int() for v in vals[6:]]==[0,existing_cash+split(alloc)[0]*1000,liabilities,0,sols,reserve_sols,4]
    await reject(spends)
    proof_doc=dict(environment="private Chia SpendSim, synthetic collateral and funds",height=int(c['sim'].block_records[-1].height),
                   programHash=kernel.get_tree_hash().hex(),deed=deed_id.hex(),spentFundingLeaf=leaf.name().hex(),
                   unspentOtherAllocation=sibling.name().hex(),retiredDeed=terminal.name().hex(),payouts=proof,
                   bookValueRemovedMicroUsd=record[5],netBackingAddedMicroUsd=split(alloc)[0]*1000,solsSupplyUnchanged=sols,
                   bundle=b.name().hex(),spendCount=len(spends))
    if cash_exit:
        proof_doc['cashExit']=await cash_fixture.prove_exit(c,holder,successor,funding_offer,asset,
            bytes32(stat[7]),bytes32(stat[11]),bytes32(stat[9]),bytes32(market[6]),sibling)
    print(json.dumps(proof_doc))
    if cash_exit:
        if os.environ.get('CASH_PROOF'):
            Path(os.environ['CASH_PROOF']).write_text(json.dumps(proof_doc,indent=2)+'\n')
        return
    if os.environ.get('RESERVE_PROOF'):
        target=Path(os.environ['RESERVE_PROOF'])
        if alloc!=870_000:target=target.with_name(target.stem+'-'+str(alloc)+target.suffix)
        target.write_text(json.dumps(proof_doc,indent=2)+'\n')
