"""Private opt-in lifecycle with actual generation issuance in Chia's simulator.

No pre-filled pool, alternate SOLS asset, invented NFT or remote chain writes.
"""
import json, os
from pathlib import Path
from dataclasses import replace
import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk,solution_for_conditions
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle,SpendableCAT,unsigned_spend_bundle_for_spendable_cats
from chia.wallet.trading.offer import Offer,OFFER_MOD_HASH
from chia.wallet.lineage_proof import LineageProof
from chia_rs import AugSchemeMPL,Coin,SpendBundle,G2Element
from chia_rs.sized_ints import uint64
from solslot_puzzles.generation_economic_reader import decode_initial_economic_inner,reconstruct_economic_successor
from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
from solslot_puzzles.generation_pool import verify_cash_generation_authorities
from solslot_puzzles.generation_redemptions import redemption_bill,treasury_inner,TreasuryInput,fund_redemption
from solslot_puzzles.funded_redemption_v1 import FundedRedemptionAllocation,FundedRedemptionPlanV1
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_reserve_claim import prepare as claim,custody_inner
from solslot_puzzles.generation_available_cash import prepare_cash_exit,accounting
from tests.test_generation_primary_batch_native import generation,prepare,sign_bundle
from tests.test_generation_mint_native import edition_for
from tests.test_generation_redemptions_native import ratified
from tests.test_generation_transactions_native import tip,apply
from tests.test_generation_governance_native import push
from tests.test_generation_registry_native import b32
from tests.reserve_cash_offer_fixture import original_offer,cat_ph

def item_commitment(item):
    t=item.terms
    _, args=item.smart_deed.uncurry(); v=list(args.as_iter())
    return Program.to([t.deed_launcher_id,v[2],v[3],v[4],t.collection_id,t.share_ppm]).get_tree_hash()

def cat_lineage(parent):
    mod,args=Program.from_bytes(bytes(parent.puzzle_reveal)).uncurry()
    assert mod==CAT_MOD
    return LineageProof(parent.coin.parent_coin_info,list(args.as_iter())[2].get_tree_hash(),parent.coin.amount)

async def prepare_mixed_reserve(generation):
    """Prepare a genesis-anchored mixed reserve and unspent maker SOLS inside the caller's open simulator.

    The returned callback submits only to the local Chia consensus simulator.
    """
    c=generation;cl=c['client'];sim=c['sim'];pool=c['pool']
    initial_governance=c['gov']
    async def included(bundle):
        assert await cl.push_tx(bundle)==(Status.SUCCESS,None)
        await sim.farm_block()
    async def unspent(coin):
        found=await cl.get_coin_record_by_name(coin.name())
        return found is not None and not found.spent
    state=decode_initial_economic_inner(pool.inner(),generation=pool.generation,registry_id=pool.registry_id,
        governance_id=pool.governance_id,launcher_id=pool.launcher_id)
    assert state.inner()==pool.inner() and state.config().pool_puzzle_version==(9 if initial_governance.reserve_status else 8)
    auth=dict(registry=c['registry'],statutes=c['parameters'],sgt=c['bindings'],admitted_asset=pool.cash_asset)
    assert verify_cash_generation_authorities(state,**auth)==state
    with pytest.raises(ValueError): verify_cash_generation_authorities(state,**dict(auth,admitted_asset=b32(93)))
    with pytest.raises(ValueError): verify_cash_generation_authorities(state,**dict(auth,registry=replace(c['registry'],administrator_id=b32(94))))
    sols=pool_token_tail_hash(pool.launcher_id)
    assert state.permanent.permanent_rules.sols_tail_hash==sols
    w=puzzle_for_pk(AugSchemeMPL.key_gen(b'B'*32).get_g1());c['sols_buyer_destination']=w.get_tree_hash()
    edition=edition_for(c); complete=c['mint'].inventories(edition)
    allocs=tuple(sorted((FundedRedemptionAllocation(i.terms.deed_launcher_id,item_commitment(i),i.terms.share_ppm,870000)
                         for i in complete),key=lambda a:a.deed_launcher_id))
    asset=pool.cash_asset; plan=FundedRedemptionPlanV1(edition.collection,b32(81),asset,870000*len(allocs),allocs).validate()
    launcher=complete[0].terms.deed_launcher_puzzle_hash
    tinner=treasury_inner(c['gov'],asset,launcher)
    origin=c['cash_origin'];acs=Program.to(1); tail=GENESIS_BY_ID_MOD.curry(origin.name())
    assert tail.get_tree_hash()==asset
    eve=Coin(origin.name(),construct_cat_puzzle(CAT_MOD,asset,acs).get_tree_hash(),uint64(plan.total_payment_amount))
    issue=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(eve,asset,acs,
        Program.to([[51,tinner.get_tree_hash(),eve.amount],[51,[],-113,tail,[]]]),limitations_program_reveal=tail)])
    await push(c,[make_spend(origin,acs,Program.to([[51,eve.puzzle_hash,eve.amount],[51,acs.get_tree_hash(),origin.amount-eve.amount]])),*issue.coin_spends])
    tcoin=Coin(eve.name(),construct_cat_puzzle(CAT_MOD,asset,tinner).get_tree_hash(),eve.amount)
    source=TreasuryInput(tcoin,issue.coin_spends[0])
    settlement,bundle,kwargs,_,_,skey=await prepare(c,True,deeds=2)
    seedread=reconstruct_economic_successor(c['pool_coin'].parent,state)
    assert seedread.action=='SEED_SOLS' and seedread.after.inner()==c['pool'].inner()
    await included(bundle)
    if (gt:=settlement.funding_tip):
        c["gov_coin"].coin=gt.coin;c["gov_coin"].parent=gt.parent;c["gov_coin"].inner=gt.inner
    # Follow both ephemeral pool spends and both registry/statutes successors.
    later=seedread; actual={s.coin.name():s for s in bundle.coin_spends}
    for leg in range(2):
        later=reconstruct_economic_successor(actual[later.successor.name()],later.after)
    assert later.after.inner()==settlement.next_pool.inner() and later.successor==settlement.successors[0].coin
    assert later.after.economics.economics.total_sols_mojos==1801801
    for key,t in zip(('parameters_coin','registry_coin'),settlement.successors[1:],strict=True):
        c[key].coin=t.coin;c[key].parent=t.parent;c[key].inner=t.inner
    row=later.inventory[0]; other=later.inventory[1]
    dcoin=next(i for i in settlement.backing_coins if i.name()==row.custody_coin_id)
    othercoin=next(i for i in settlement.backing_coins if i.name()==other.custody_coin_id)
    deed=HeldSmartDeedTip(c['mint'].launcher_id,row.deed_launcher_id,
        custody_inner(pool.launcher_id,row.deed_commitment),dcoin,actual[dcoin.parent_coin_info])
    idx=next(j for j,a in enumerate(allocs) if a.deed_launcher_id==row.deed_launcher_id)
    bill=redemption_bill(c['gov'],source,plan,launcher)
    prop=await ratified(c,bill)
    funded=fund_redemption(c['gov'],tip(c['gov_coin']),c['registry'],tip(c['registry_coin']),prop,source,plan,launcher)
    await apply(c,funded.operation); c['gov']=funded.governance
    claimed=claim(pool=settlement.successors[0],deed=deed,inventory=[r.as_program_value() for r in later.inventory],
         governance=c['gov'],treasury_coin=tcoin,funding_coin=funded.funded.leaf_coins[idx],
         funding_lineage=funded.funded.leaf_lineage_proof,plan=plan,allocation=allocs[idx])
    cc,rc,company=claimed.destinations
    assert claimed.amounts==(861300,2610,6090)
    await included(claimed.bundle)
    cr=reconstruct_economic_successor(claimed.next_pool.parent,later.after)
    assert cr.inventory==(other,) and cr.successor==claimed.next_pool.coin
    assert await unspent(othercoin) and not await unspent(dcoin)
    assert all([await unspent(leaf) for j,leaf in enumerate(funded.funded.leaf_coins) if j!=idx])
    cash=next(x for x in claimed.bundle.additions() if x.puzzle_hash==cat_ph(asset,cc) and x.amount==861300)
    cashparent=next(s for s in claimed.bundle.coin_spends if s.coin.name()==cash.parent_coin_info)
    coin=next(x for x in bundle.additions() if x.puzzle_hash==construct_cat_puzzle(CAT_MOD,sols,w).get_tree_hash() and x.amount==1801800)
    cs=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(coin,sols,w,solution_for_conditions([
        [51,w.get_tree_hash(),100000],[51,w.get_tree_hash(),coin.amount-100000]]),lineage_proof=cat_lineage(actual[coin.parent_coin_info]))])
    split=sign_bundle(cs,[skey]);await included(split)
    tender=next(x for x in split.additions() if x.amount==100000)
    holder=dict(wallet=w,key=skey,asset=sols,lineage=cat_lineage(split.coin_spends[0]))
    e=cr.after.economics.economics
    assert (e.inventory_nav_micro_usd,e.treasury_assets_micro_usd,e.deed_count)==(3000000000,861300000,1)
    end=int(sim.timestamp)+300
    # This provisional offer only exercises refusal on the mixed state.
    original=original_offer(holder,tender,asset,1000,end)
    k=dict(registry_tip=tip(c['registry_coin']),policy=cr.after.config().policy(),pool=claimed.next_pool,cash=cash,cash_lineage=cat_lineage(cashparent),
        original=original,expires=end)
    return dict(
        initial_governance=initial_governance,
        cl=cl,
        sim=sim,
        state=state,
        seedread=seedread,
        actual=actual,
        settlement=settlement,
        pool=pool,
        sols=sols,
        bundle=bundle,
        funded=funded,
        claimed=claimed,
        cr=cr,
        cash=cash,
        cashparent=cashparent,
        tender=tender,
        holder=holder,
        original=original,
        plan=plan,
        allocs=allocs,
        otherdeed=HeldSmartDeedTip(c['mint'].launcher_id,other.deed_launcher_id,custody_inner(pool.launcher_id,other.deed_commitment),othercoin,actual[othercoin.parent_coin_info]),
        treasury=tcoin,
        k=k,
        end=end,
        asset=asset,

        cc=cc,
        rc=rc,
        company=company,
        w=w,
        e=e,
        other=other,
        othercoin=othercoin,
        included=included,
        unspent=unspent,
    )

async def prepare_all_cash_reserve(generation):
    """Reconcile both governed holdings before an original SOLS offer is prepared."""
    p=await prepare_mixed_reserve(generation)
    with pytest.raises(ValueError,match='all-cash'): prepare_cash_exit(**p['k'])
    op=[p['cash'].parent_coin_info,int(p['cash'].amount),100000,p['w'].get_tree_hash(),1000,b32(60),p['end']]
    inner=p['claimed'].next_pool.inner
    native=p['claimed'].next_pool.spend(Program.to([p['claimed'].next_pool.coin.name(),inner.get_tree_hash(),1,
        b'SOLS_FOR_AVAILABLE_CASH',op,p['k']['policy'],p['k']['registry_tip'].inner.get_tree_hash()]))
    from chia.wallet.util.compute_additions import compute_additions
    with pytest.raises(ValueError): compute_additions(native)
    p['mixed']=p['cr']
    from solslot_puzzles.generation_reserve_funding_reader import read_confirmed_reserve_claims
    reader=dict(chain=p['cl'],initial=p['initial_governance'],expected_tip=generation['gov_coin'].coin)
    obligations=await read_confirmed_reserve_claims(**reader,pool=p['mixed'].after,inventory=p['mixed'].inventory)
    assert len(obligations)==1 and obligations[0].protected_amount==861300
    assert obligations[0].allocation.deed_launcher_id==p['other'].deed_launcher_id
    assert obligations[0].leaf in p['funded'].funded.leaf_coins
    with pytest.raises(ValueError,match='replay bound'):
        await read_confirmed_reserve_claims(**reader,pool=p['mixed'].after,inventory=p['mixed'].inventory,limit=1)

    row=p['other']; allocs=p['allocs']; funded=p['funded']
    idx=next(j for j,a in enumerate(allocs) if a.deed_launcher_id==row.deed_launcher_id)
    second=claim(pool=p['claimed'].next_pool,deed=p['otherdeed'],inventory=[row.as_program_value()],
        governance=generation['gov'],treasury_coin=p['treasury'],funding_coin=funded.funded.leaf_coins[idx],
        funding_lineage=funded.funded.leaf_lineage_proof,plan=p['plan'],allocation=allocs[idx])
    from solslot_puzzles.generation_reserve_funding_reader import prepare_confirmed_reserve_collection
    rebuilt=await prepare_confirmed_reserve_collection(chain=p['cl'],initial=p['initial_governance'],
        governance=generation['gov'],governance_tip=tip(generation['gov_coin']),pool=p['mixed'].after,
        pool_tip=p['claimed'].next_pool,inventory=p['mixed'].inventory,deed=p['otherdeed'])
    assert rebuilt.bundle==second.bundle
    await p['included'](rebuilt.bundle)
    p['cr']=reconstruct_economic_successor(second.next_pool.parent,p['mixed'].after)
    assert p['cr'].inventory==() and p['cr'].successor==second.next_pool.coin
    assert await read_confirmed_reserve_claims(**reader,pool=p['cr'].after,inventory=())==()
    with pytest.raises(ValueError,match='spent or ambiguous'):
        await read_confirmed_reserve_claims(**reader,pool=p['mixed'].after,inventory=p['mixed'].inventory)

    e=p['cr'].after.economics.economics
    assert (e.inventory_nav_micro_usd,e.treasury_assets_micro_usd,e.deed_count)==(0,1722600000,0)
    assert not await p['unspent'](p['othercoin']) and await p['unspent'](p['cash'])
    p['e']=e;p['swept']=second
    p['gross'],p['parts']=accounting(assets=e.treasury_assets_micro_usd,total=e.total_sols_mojos,
        reserve=e.reserve_sols_mojos,tender=int(p['tender'].amount),cash=int(p['cash'].amount))
    p['end']=int(p['sim'].timestamp)+300
    p['original']=original_offer(p['holder'],p['tender'],p['asset'],p['parts'][0],p['end'])
    p['k']=dict(p['k'],original=p['original'],expires=p['end'],pool=second.next_pool)
    return p

@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-cash','batch-stable-resale'],indirect=True)
async def test_actual_issuance_and_sweep_before_cash_exit(generation):
    prepared=await prepare_all_cash_reserve(generation)
    cl=prepared['cl']
    seedread=prepared['seedread']
    settlement=prepared['settlement']
    pool=prepared['pool']
    sols=prepared['sols']
    bundle=prepared['bundle']
    funded=prepared['funded']
    claimed=prepared['claimed']
    cr=prepared['cr']
    cash=prepared['cash']
    tender=prepared['tender']
    original=prepared['original']
    k=prepared['k']
    end=prepared['end']
    asset=prepared['asset']
    gross=prepared['gross']
    parts=prepared['parts']
    cc=prepared['cc']
    rc=prepared['rc']
    company=prepared['company']
    w=prepared['w']
    e=prepared['e']
    other=prepared['other']
    othercoin=prepared['othercoin']
    included=prepared['included']
    unspent=prepared['unspent']
    accepted=prepare_cash_exit(**k)
    assert (accepted.gross,accepted.amounts)==(gross,parts)
    # The original offer is the only signed leg, including when settling offline.
    assert accepted.bundle.aggregated_signature==original._bundle.aggregated_signature
    assert accepted.next_registry.inner==k['registry_tip'].inner
    assert accepted.next_registry.parent.coin==k['registry_tip'].coin
    with pytest.raises(ValueError,match='policy'):
        prepare_cash_exit(**dict(k,policy=Program.to(1)))
    with pytest.raises(ValueError,match='differs'):
        prepare_cash_exit(**dict(k,original=original_offer(prepared['holder'],tender,asset,parts[0]+1,end)))

    expired=prepare_cash_exit(**dict(k,expires=int(prepared['sim'].timestamp)-10))
    assert (await cl.push_tx(expired.bundle))[0]==Status.FAILED
    assert (await cl.push_tx(SpendBundle(accepted.bundle.coin_spends,G2Element())))[0]==Status.FAILED
    for ix,sp in enumerate(accepted.bundle.coin_spends):
        assert (await cl.push_tx(SpendBundle([v for j,v in enumerate(accepted.bundle.coin_spends) if j!=ix],
                accepted.bundle.aggregated_signature)))[0]==Status.FAILED
    await included(accepted.bundle)
    assert not await unspent(k['registry_tip'].coin) and await unspent(accepted.next_registry.coin)
    out=await cl.get_coin_record_by_name(accepted.next_pool.coin.name())
    final=reconstruct_economic_successor(accepted.next_pool.parent,cr.after)
    assert final.successor==out.coin and final.inventory==()
    assert final.after.economics.economics.reserve_sols_mojos==100001
    assert final.after.economics.economics.treasury_assets_micro_usd==e.treasury_assets_micro_usd-gross*1000
    assert final.after.economics.economics.total_sols_mojos==e.total_sols_mojos and not await unspent(othercoin)
    for asset_id,dest,n in [(asset,w.get_tree_hash(),parts[0]),(asset,rc,parts[1]),(asset,company,parts[2]),
                             (asset,cc,cash.amount-gross),(sols,pool.permanent.reserve_puzzle_hash,tender.amount)]:
        pcoin=next(o for o in accepted.bundle.additions() if o.puzzle_hash==cat_ph(asset_id,dest) and o.amount==n)
        assert await unspent(pcoin)
    assert not await unspent(cash) and not await unspent(tender)
    if (directory:=os.environ.get('CASH_PAUSE_PROOF_DIR')):
        version=cr.after.config().pool_puzzle_version
        Path(directory,f'cash-exit-v{version}.json').write_text(json.dumps(dict(
            environment='Local Chia SpendSim with a synthetic issuer and a signed native holder offer',
            poolVersion=version,componentKernel=pool.component().kernel_hash.hex(),bundle=accepted.bundle.name().hex(),
            registryInput=k['registry_tip'].coin.name().hex(),registrySuccessor=accepted.next_registry.coin.name().hex(),
            holderOffer=original.name().hex(),holderTender=int(tender.amount),grossCash=gross,
            holderCash=parts[0],rewardCash=parts[1],companyCash=parts[2],cashChange=int(cash.amount)-gross,
            spendCount=len(accepted.bundle.coin_spends),confirmedBlock=int(out.confirmed_block_index),
            scope=4,additionalSignatures=0),indent=2)+'\n')
    if os.environ.get('PRIVATE_LOCAL_RECEIPT'):
        Path(os.environ['PRIVATE_LOCAL_RECEIPT']).write_text(json.dumps(dict(scope='Local Chia consensus only, synthetic project and settlement asset',
            kernel=pool.component().kernel_hash.hex(),pool=pool.launcher_id.hex(),solsTail=sols.hex(),settlementAsset=asset.hex(),seed=seedread.successor.name().hex(),
            originalTender=original.name().hex(),nativeBatch=bundle.name().hex(),funded=funded.operation.bundle().name().hex(),reserveClaim=claimed.bundle.name().hex(),
            nativeCashExit=accepted.bundle.name().hex(),nativeSpendCount=len(accepted.bundle.coin_spends),height=int(out.confirmed_block_index),
            secondSettledDeed=othercoin.name().hex(),secondClaim=prepared['swept'].bundle.name().hex(),grossCashAtomic=gross,paidAtomic=parts[0],sgtAtomic=parts[1],companyAtomic=parts[2],
            circulatingBefore=e.circulating_sols_mojos,tenderAtomic=tender.amount,cashChangeAtomic=int(cash.amount)-gross),indent=2)+'\n')

@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-cash','batch-stable-resale'],indirect=True)
async def test_already_signed_cash_offer_respects_confirmed_pause(generation):
    """A standing signed order gets no priority over a governance pause."""
    from solslot_puzzles.generation_registry import inner_solution, PauseScope
    from tests.test_generation_registry_native import authorize
    from chia.wallet.util.compute_additions import compute_additions
    p=await prepare_all_cash_reserve(generation)
    k=p['k']; pool=k['pool']; current=generation['registry']; reg=generation['registry_coin']; admin=generation['admin_coin']
    eligible=prepare_cash_exit(**k); signed=k['original']._bundle.aggregated_signature
    assert eligible.bundle.aggregated_signature==signed
    async def pause(state, scope):
        consent=authorize(admin,reg,Program.to([b'PAUSE_NEW_OPERATIONS',state.generation,state.pause_epoch,int(scope)]).get_tree_hash())
        spend=reg.spend(inner_solution('PAUSE',reg.coin,[admin.inner.get_tree_hash(),int(scope)]))
        await p['included'](SpendBundle([spend,consent],G2Element()))
        state=state.paused(int(scope));reg.advance(spend,state.inner());admin.advance(consent,admin.inner)
        return state
    # Even an unrelated scope moves the unique registry input. The same original
    # file can be refreshed while the relevant scope is still open.
    current=await pause(current,PauseScope.MINT)
    k=dict(k,registry_tip=tip(reg))
    elsewhere=prepare_cash_exit(**k)
    assert elsewhere.bundle.aggregated_signature==signed and elsewhere.next_registry.parent.coin==reg.coin
    status,err=await p['cl'].push_tx(eligible.bundle)
    assert status==Status.FAILED and err
    current=await pause(current,PauseScope.NEW_OFFERS)
    status,err=await p['cl'].push_tx(elsewhere.bundle)
    assert status==Status.FAILED and err
    with pytest.raises(ValueError,match='paused'):
        prepare_cash_exit(**dict(k,registry_tip=tip(reg)))
    # Independent verification of the compiled registry rule, with EXACT saved
    # terms and target copied from the formerly-valid native permission.
    prev=Program.from_bytes(bytes(elsewhere.next_registry.parent.solution)).at('rrf')
    [action,_,values]=list(prev.as_iter())
    assert action.as_atom()==b'AUTHORIZE_NEW' and values.first().as_int()==int(PauseScope.NEW_OFFERS)
    paused_permission=reg.spend(inner_solution('AUTHORIZE_NEW',reg.coin,list(values.as_iter())))
    with pytest.raises(ValueError): compute_additions(paused_permission)
    assert await p['unspent'](pool.coin) and await p['unspent'](p['cash']) and await p['unspent'](p['tender'])
    # A pause on new business does not hold the user's funds hostage. The wallet
    # may cancel the outstanding maker offer by spending its own tender coin.
    holder=p['holder'];tender=p['tender']
    cancel=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(tender,p['sols'],holder['wallet'],
        solution_for_conditions([[51,holder['wallet'].get_tree_hash(),int(tender.amount)]]),lineage_proof=holder['lineage'])])
    await p['included'](sign_bundle(cancel,[holder['key']]))
    assert not await p['unspent'](tender)
    assert await p['unspent'](pool.coin) and await p['unspent'](p['cash'])
