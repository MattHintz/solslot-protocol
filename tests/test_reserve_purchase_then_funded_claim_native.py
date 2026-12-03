"""One launcher through reserve entry, purchase with SOLS and funded holder retirement.

All signatures, funds, blocks and asset values are synthetic. No remote providers.
"""
from dataclasses import replace
from pathlib import Path
import os,json
from hashlib import sha256
import pytest
from chia.consensus.condition_tools import conditions_dict_for_solution,pkm_pairs_for_conditions_dict
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH,lineage_proof_for_coinsol,launch_conditions_and_coinsol
from chia.wallet.cat_wallet.cat_utils import CAT_MOD,construct_cat_puzzle
from chia_rs import AugSchemeMPL,Coin,G2Element,SpendBundle
from chia_rs.sized_ints import uint64
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_reserve_claim import custody_inner
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_vault_identity import build_generation_identity_bundle
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner,puzzle_for_vault_sols_cat
from solslot_puzzles.vault_driver import puzzle_for_p2_vault,one_leaf_merkle_root
from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
from solslot_puzzles.generation_reserve_exchange import prepare as prepare_exchange
from tests.test_generation_registry_native import Singleton,b32
from tests.test_generation_primary_batch_native import generation,prepare
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_governance_native import push
from tests.test_generation_mint_native import edition_for
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
from chia.wallet.trading.offer import Offer
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.cat_wallet.cat_utils import SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.util.curry_and_treehash import curry_and_treehash,calculate_hash_of_quoted_mod_hash
from solslot_puzzles.funded_redemption_v1 import (
    CANONICAL_DEED_SETTLEMENT_INNER, FundedRedemptionAllocation, FundedRedemptionPlanV1,
    aggregate_direct_redemption, build_permanent_redemption_offer,
)
from solslot_puzzles.generation_vault_redemption import accept_funded_redemption,review_funded_redemption
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_redemptions import TreasuryInput, redemption_bill, treasury_inner, fund_redemption
from solslot_puzzles.generation_reserve_claim import prepare as reserve_claim
from tests.test_cash_generation_lineage_private import item_commitment
from tests.test_generation_redemptions_native import ratified
from tests.test_generation_transactions_native import apply


@pytest.fixture
def stamped_policy(monkeypatch):
    import tests.test_sols_swap_v4_driver as src
    vals=[AugSchemeMPL.key_gen(bytes([v])*32) for v in (111,112,113)]
    policy=make_bridge_policy_hash([bytes(v.get_g1()) for v in vals],2)
    monkeypatch.setattr(src,'RULES',replace(src.RULES,zkpassport_policy_hash=policy))


async def prefund_treasury(c):
    """Issue genuine simulator CATs to the generation treasury; governance allocates them later."""
    pool=c['pool']; edition=edition_for(c); complete=c['mint'].inventories(edition); acs=Program.to(1)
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
    return source, plan, launcher


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-stable-resale'],indirect=True)
async def test_same_reserve_deed_redeemed_once_by_its_new_holder(generation, stamped_policy, tmp_path):
    await exercise_holder_cycle(generation,tmp_path)


async def exercise_holder_cycle(generation,tmp_path,authenticated_relay=None):
    c=generation;initial=(c['issuance_plan'],c['registry'],c['gov'],(c['parameters'],c['mint'],c['pool']))
    cl=c['client'];sim=c['sim'];acs=Program.to(1);pool=c['pool']
    source,plan,launcher_ph=await prefund_treasury(c)
    async def include(bundle):
        assert await cl.push_tx(bundle)==(Status.SUCCESS,None)
        await sim.farm_block()
    async def unspent(coin):
        found=await cl.get_coin_record_by_name(coin.name());return found is not None and not found.spent
    key=AugSchemeMPL.key_gen(b'Q'*32);public=bytes(key.get_g1());validators=[AugSchemeMPL.key_gen(bytes([v])*32) for v in (111,112,113)]
    pubs=tuple(bytes(v.get_g1()) for v in validators);bridge=make_bridge_policy_hash(pubs,2);assert bridge==pool.config().permanent_rules.zkpassport_policy_hash
    sources=[r.coin for r in await cl.get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False) if r.coin.amount>4]
    origin,bp=sources[:2];launcher=Coin(origin.name(),SINGLETON_LAUNCHER_HASH,uint64(1)).name()
    vp=dict(vault_launcher_id=launcher,owner_pubkey=public,auth_type=1,members_merkle_root=one_leaf_merkle_root(public),
            pool_launcher_id=pool.launcher_id,zkpassport_bridge_policy_hash=bridge)
    inner=vault_inner(**vp);conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    conditions.append(Program.to([51,acs.get_tree_hash(),origin.amount-1]))
    await push(c,[make_spend(origin,acs,Program.to(conditions)),launch,make_spend(bp,acs,Program.to([[51,bridge,1],[51,acs.get_tree_hash(),bp.amount-1]]))])
    v=Singleton(inner,launch);root=b32(30);now=int(sim.timestamp)
    stamped=build_generation_identity_bundle(bridge_parent_id=bp.name(),bridge_amount=1,validator_pubkeys=pubs,threshold=2,
        signer_indices=(0,1),vault_coin=v.coin,vault_launcher_id=v.launcher,owner_pubkey_bytes=public,auth_type=1,
        members_merkle_root=vp['members_merkle_root'],pool_launcher_id=pool.launcher_id,new_identity_attest_root=root,
        attestation_leaf_hash=root,scoped_nullifier=b32(60),nullifier_type=1,service_scope_hash=b32(62),
        service_subscope_hash=b32(63),proof_timestamp=now,current_timestamp=now,lineage_proof=lineage_proof_for_coinsol(v.parent),signature_data=b'')
    await include(signed(list(stamped.spend_bundle.coin_spends),[key,*validators]))
    v.advance(stamped.vault_spend,vault_inner(**vp,identity_attest_root=root));vtip=tip(v)
    c['sols_buyer_destination']=puzzle_for_vault_sols_inner(config=pool.config(),vault_launcher_id=launcher).get_tree_hash()
    edition=edition_for(c);orig=c['mint'].inventories(edition)
    acquired,settled,k,_,_,_=await prepare(c,True,deeds=2)
    await include(settled)
    pool=acquired.next_pool;row=acquired.receipts[0].record;inv=acquired.receipts[-1].next_inventory
    backing=next(j for j in acquired.backing_coins if j.name()==row.custody_coin_id)
    exact={s.coin.name():s for s in settled.coin_spends};deed=HeldSmartDeedTip(c['mint'].launcher_id,row.deed_launcher_id,
        custody_inner(pool.launcher_id,row.deed_commitment),backing,exact[backing.parent_coin_info])
    ph=puzzle_for_vault_sols_cat(config=pool.config(),vault_launcher_id=v.launcher).get_tree_hash()
    tender,=(i for i in settled.additions() if i.puzzle_hash==ph and i.amount==1801800)
    offset=next(j for j,i in enumerate(orig) if i.terms.deed_launcher_id==row.deed_launcher_id)
    kw=dict(pool=pool,pool_tip=acquired.successors[0],statutes=k['statutes'],statutes_tip=acquired.successors[1],
        registry=k['registry'],registry_tip=acquired.successors[2],collections=k['collections'],inventory=inv,deed=deed,
        edition=edition,minted=orig[offset],offset=offset,vault_tip=vtip,owner_key=public,payment_coin=tender,
        payment_parent=exact[tender.parent_coin_info],now=int(sim.timestamp),expires=int(sim.timestamp)+300)
    kw.update(governance=c['gov'], governance_tip=acquired.funding_tip)
    result=prepare_exchange(**kw)
    tx=signed(list(result.candidate.coin_spends),[key])
    await include(tx)
    from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
    ps=next(i for i in tx.coin_spends if i.coin==acquired.successors[0].coin)
    replay=reconstruct_economic_successor(ps,pool)
    assert replay.action=='SOLS_TO_DEED' and all(r.deed_launcher_id!=deed.launcher_id for r in replay.inventory)
    assert not await unspent(deed.coin) and not await unspent(tender)
    assert await unspent(result.delivered.coin) and await unspent(result.change) and all([await unspent(x) for x in result.credit])
    assert result.delivered.launcher_id==row.deed_launcher_id and result.delivered.inner==puzzle_for_p2_vault(v.launcher)
    assert sum(x.amount for x in result.credit)+result.change.amount==tender.amount and (await cl.push_tx(tx))[0]!=Status.SUCCESS

    # Follow the *actual* governance, registry, statutes and recipient-vault spends.
    for name, prev in (('gov_coin',acquired.funding_tip),('registry_coin',acquired.successors[2]),
                       ('parameters_coin',acquired.successors[1])):
        obj=c[name];obj.inner,obj.coin,obj.parent=prev.inner,prev.coin,prev.parent
        actual=next(sp for sp in tx.coin_spends if sp.coin==prev.coin)
        obj.advance(actual,prev.inner);assert await unspent(obj.coin)
    v.advance(next(sp for sp in tx.coin_spends if sp.coin==v.coin),v.inner)
    assert await unspent(v.coin)
    delivered=result.delivered
    idx=next(i for i,a in enumerate(plan.allocations) if a.deed_launcher_id==row.deed_launcher_id)
    allocation=plan.allocations[idx]
    assert allocation.deed_commitment==row.deed_commitment
    assert plan.collection_id==row.collection_id
    assert delivered.launcher_id==deed.launcher_id==orig[offset].terms.deed_launcher_id
    bill=redemption_bill(c['gov'],source,plan,launcher_ph);proposal=await ratified(c,bill)
    funded=fund_redemption(c['gov'],tip(c['gov_coin']),c['registry'],tip(c['registry_coin']),
        proposal,source,plan,launcher_ph)
    await apply(c,funded.operation); c['gov']=funded.governance
    leaf=funded.funded.leaf_coins[idx]
    assert leaf.amount==870000 and await unspent(leaf)
    pool_tip=SingletonTip(pool.launcher_id,replay.after.inner(),replay.successor,ps)
    rkw=dict(pool=pool_tip,inventory=[i.as_program_value() for i in replay.inventory],governance=c['gov'],
        treasury_coin=source.coin,funding_coin=leaf,funding_lineage=funded.funded.leaf_lineage_proof,
        plan=plan,allocation=allocation)
    with pytest.raises(ValueError,match='not held by the reserve'):
        reserve_claim(deed=delivered,**rkw)
    with pytest.raises(ValueError,match='absent or duplicated'):
        reserve_claim(deed=deed,**rkw)
    # Even if the old reserve owner uses its previously valid chain snapshot,
    # native consensus refuses the same already-spent deed and pool coins.
    stale=reserve_claim(deed=deed,**dict(rkw,pool=acquired.successors[0],
                      inventory=[i.as_program_value() for i in inv]))
    stale_result,stale_reason=await cl.push_tx(stale.bundle)
    assert stale_result==Status.FAILED and stale_reason.name=='DOUBLE_SPEND'
    assert await unspent(leaf) and await unspent(delivered.coin)
    maker,_=build_permanent_redemption_offer(funding_coin=leaf,funding_lineage_proof=funded.funded.leaf_lineage_proof,
        plan=plan,allocation=allocation,deed_singleton_struct=delivered.structure)
    offer_text=maker.to_bech32(); maker=Offer.from_bech32(offer_text)
    receiver=puzzle_for_p2_vault(v.launcher)
    args=dict(vault=tip(v),deed=delivered,leaf_coin=leaf,plan=plan,allocation=allocation,
              payment_destination=receiver.get_tree_hash())
    with pytest.raises(ValueError,match='verified generation custody'):
        review_funded_redemption(**dict(args,deed=deed))
    with pytest.raises(ValueError,match='exact immutable funded leaf'):
        review_funded_redemption(**dict(args,leaf_coin=next(x for x in funded.funded.leaf_coins if x!=leaf)))
    acc=accept_funded_redemption(**args)
    spends=list(aggregate_direct_redemption(maker_offer=maker,acceptance=acc).to_valid_spend().coin_spends)
    assert (await cl.push_tx(SpendBundle(spends,G2Element())))[0]==Status.FAILED
    wrong=AugSchemeMPL.key_gen(b'F'*32)
    pairs=[pair for s in spends for pair in pkm_pairs_for_conditions_dict(
        conditions_dict_for_solution(s.puzzle_reveal,s.solution,11_000_000_000),s.coin,
        DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA)]
    assert pairs and all(pubkey==key.get_g1() for pubkey,_ in pairs)
    wrong_sig=AugSchemeMPL.aggregate([AugSchemeMPL.sign(wrong,message) for _,message in pairs])
    bad_status,bad_reason=await cl.push_tx(SpendBundle(spends,wrong_sig))
    assert bad_status==Status.FAILED and bad_reason.name=='BAD_AGGREGATE_SIGNATURE' 
    assert await unspent(leaf) and await unspent(delivered.coin)
    signed_bundle=signed(spends,[key]); taker=Offer(acc.taker_offer.requested_payments,
        WalletSpendBundle(acc.taker_offer.coin_spends(),signed_bundle.aggregated_signature),acc.taker_offer.driver_dict)
    matched=aggregate_direct_redemption(maker_offer=maker,acceptance=replace(acc,taker_offer=taker))
    complete_bundle=matched.to_valid_spend(); assert matched.is_valid() and matched.fees()==0
    assert {bytes(s) for s in spends}=={bytes(s) for s in complete_bundle.coin_spends}
    if authenticated_relay:
        await authenticated_relay(c,v,key,initial,delivered,complete_bundle,maker)
    else:
        await include(complete_bundle)
    cat_wallet=construct_cat_puzzle(CAT_MOD,plan.payment_asset_id,receiver).get_tree_hash()
    hash_of_sink=curry_and_treehash(calculate_hash_of_quoted_mod_hash(SINGLETON_MOD.get_tree_hash()),
                                    delivered.structure.get_tree_hash(),CANONICAL_DEED_SETTLEMENT_INNER)
    payout,=(x for x in complete_bundle.additions() if x.amount==allocation.payment_amount and x.puzzle_hash==cat_wallet)
    retired,=(x for x in complete_bundle.additions() if x.amount==1 and x.puzzle_hash==hash_of_sink)
    pay_rec,retire_rec,leaf_rec,deed_rec=[await cl.get_coin_record_by_name(x.name()) for x in (payout,retired,leaf,delivered.coin)]
    height=pay_rec.confirmed_block_index
    assert height==retire_rec.confirmed_block_index==leaf_rec.spent_block_index==deed_rec.spent_block_index>0
    assert not pay_rec.spent and not retire_rec.spent and leaf_rec.spent and deed_rec.spent
    other=[x for i,x in enumerate(funded.funded.leaf_coins) if i!=idx]
    assert other and all([await unspent(x) for x in other])
    duplicate_status,duplicate_reason=await cl.push_tx(complete_bundle)
    assert duplicate_status==Status.FAILED and duplicate_reason.name=='DOUBLE_SPEND'
    assert await unspent(payout) and await unspent(retired)
    before=await cl.get_coin_record_by_name(deed.coin.name())
    assert before.spent_block_index==deed_rec.confirmed_block_index<height
    receipt=dict(evidence='Independent Chia SpendSim; synthetic test CAT and holders only',
        collection=plan.collection_id.hex(), original_deed_launcher=deed.launcher_id.hex(),
        primary_reserve_coin=deed.coin.name().hex(), new_holder_vault=v.launcher.hex(),
        holder_deed_coin=delivered.coin.name().hex(), reverse_spend_bundle=tx.name().hex(),
        reserve_sale_height=int(before.spent_block_index), proposal=proposal.hex(), settlement=plan.settlement_id.hex(),
        funding_leaf=leaf.name().hex(),funded_asset=plan.payment_asset_id.hex(),
        permanent_offer_file_sha256=sha256(offer_text.encode()).hexdigest(),claim_bundle=complete_bundle.name().hex(),
        payout_coin=payout.name().hex(),payee_cat_puzzle_hash=payout.puzzle_hash.hex(),
        payout_in_asset_units=int(payout.amount),retirement_coin=retired.name().hex(),
        retirement_full_puzzle_hash=hash_of_sink.hex(),retirement_inner_hash=CANONICAL_DEED_SETTLEMENT_INNER.hex(),
        retirement_amount=int(retired.amount),same_confirmation_block=int(height),
        other_unspent_allocations=len(other), prior_reserve_no_longer_eligible=True,
        stale_reserve_rejection=stale_reason.name,wrong_owner_signature_rejection=bad_reason.name,
        missing_signature_rejected=True,repeat_rejection=duplicate_reason.name)
    out=Path(os.getenv('SOLSLOT_TEST_RECEIPT',tmp_path/'holder-redemption.json'))
    out.write_text(json.dumps(receipt,indent=2)+'\n')
