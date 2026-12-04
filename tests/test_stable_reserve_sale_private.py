"""Independent original holder BLS offer, genuine governed reserve, confirmed CAT/deed receipts."""
import json,os
from pathlib import Path
from dataclasses import replace
import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.trading.offer import Offer,OFFER_MOD_HASH
from chia.wallet.conditions import CreateCoin
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH,lineage_proof_for_coinsol,launch_conditions_and_coinsol
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk,solution_for_conditions,calculate_synthetic_secret_key,DEFAULT_HIDDEN_PUZZLE_HASH
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle,SpendableCAT,unsigned_spend_bundle_for_spendable_cats
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.lineage_proof import LineageProof
from chia_rs import AugSchemeMPL,Coin,G2Element,SpendBundle
from chia_rs.sized_ints import uint64
from solslot_puzzles.generation_stable_reserve_sale import prepare_stable_reserve_sale
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_reserve_claim import custody_inner
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_vault_identity import build_generation_identity_bundle
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
from solslot_puzzles.primary_purchase_v2_driver import smart_deed_singleton_driver,chia_cat_driver
from tests.test_generation_registry_native import Singleton,b32
from tests.test_generation_primary_batch_native import generation,prepare,sign_bundle
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_governance_native import push

async def prepare_sale_world(generation):
    """Return the genuine unfunded reserve, original signed offer and verified vault before any sale."""
    initial_governance=generation['gov']
    c=generation;cl=c['client'];sim=c['sim'];acs=Program.to(1);pool=c['pool'];asset=pool.cash_asset
    async def include(bundle):
        assert await cl.push_tx(bundle)==(Status.SUCCESS,None)
        await sim.farm_block()
    async def unspent(coin):
        found=await cl.get_coin_record_by_name(coin.name())
        return found is not None and not found.spent
    key=AugSchemeMPL.key_gen(b'Q'*32);public=bytes(key.get_g1());w=puzzle_for_pk(key.get_g1())
    synthetic=calculate_synthetic_secret_key(key,DEFAULT_HIDDEN_PUZZLE_HASH)
    origin=c['cash_origin'];tail=GENESIS_BY_ID_MOD.curry(origin.name());assert tail.get_tree_hash()==asset
    eve=Coin(origin.name(),construct_cat_puzzle(CAT_MOD,asset,acs).get_tree_hash(),uint64(4000000))
    issue=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(eve,asset,acs,Program.to([
        [51,w.get_tree_hash(),eve.amount],[51,[],-113,tail,[]]]),limitations_program_reveal=tail)])
    await push(c,[make_spend(origin,acs,Program.to([[51,eve.puzzle_hash,eve.amount],[51,acs.get_tree_hash(),origin.amount-eve.amount]])),*issue.coin_spends])
    tender=Coin(eve.name(),construct_cat_puzzle(CAT_MOD,asset,w).get_tree_hash(),eve.amount)
    validators=[AugSchemeMPL.key_gen(bytes([v])*32) for v in (111,112,113)]
    pubs=tuple(bytes(v.get_g1()) for v in validators);bridge=make_bridge_policy_hash(pubs,2)
    sources=[r.coin for r in await cl.get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False) if r.coin.amount>4]
    origin,bp=sources[:2];launcher=Coin(origin.name(),SINGLETON_LAUNCHER_HASH,uint64(1)).name()
    vp=dict(vault_launcher_id=launcher,owner_pubkey=public,auth_type=1,members_merkle_root=Program.to(public).get_tree_hash(),
            pool_launcher_id=pool.launcher_id,zkpassport_bridge_policy_hash=bridge)
    inner=vault_inner(**vp);conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    conditions.append(Program.to([51,acs.get_tree_hash(),origin.amount-1]))
    await push(c,[make_spend(origin,acs,Program.to(conditions)),launch,
        make_spend(bp,acs,Program.to([[51,bridge,1],[51,acs.get_tree_hash(),bp.amount-1]]))])
    v=Singleton(inner,launch);root=b32(30);now=int(sim.timestamp)
    stamped=build_generation_identity_bundle(bridge_parent_id=bp.name(),bridge_amount=1,validator_pubkeys=pubs,threshold=2,
        signer_indices=(0,1),vault_coin=v.coin,vault_launcher_id=v.launcher,owner_pubkey_bytes=public,auth_type=1,
        members_merkle_root=vp['members_merkle_root'],pool_launcher_id=pool.launcher_id,new_identity_attest_root=root,
        attestation_leaf_hash=root,scoped_nullifier=b32(60),nullifier_type=1,service_scope_hash=b32(62),
        service_subscope_hash=b32(63),proof_timestamp=now,current_timestamp=now,lineage_proof=lineage_proof_for_coinsol(v.parent),signature_data=b'')
    await include(signed(list(stamped.spend_bundle.coin_spends),[key,*validators]))
    v.advance(stamped.vault_spend,vault_inner(**vp,identity_attest_root=root))
    acquired,settled,k,_,_,_=await prepare(c,True)
    await include(settled)
    if (gt:=acquired.funding_tip):
        c["gov_coin"].coin=gt.coin;c["gov_coin"].parent=gt.parent;c["gov_coin"].inner=gt.inner
    row=acquired.receipt.record; held=acquired.backing_coin
    parent,=(sp for sp in settled.coin_spends if sp.coin.name()==held.parent_coin_info)
    deed=HeldSmartDeedTip(c['mint'].launcher_id,row.deed_launcher_id,custody_inner(pool.launcher_id,row.deed_commitment),held,parent).validate()
    dest=puzzle_for_p2_vault(v.launcher).get_tree_hash();end=int(sim.timestamp)+300
    drivers={asset:chia_cat_driver(asset),deed.launcher_id:smart_deed_singleton_driver(deed.launcher_id,deed.launcher_puzzle.get_tree_hash())}
    def buy(amount=3030000,to=dest):
        requests=Offer.notarize_payments({deed.launcher_id:[CreateCoin(to,uint64(1),[to])]},[tender])
        cond=[[51,OFFER_MOD_HASH,amount],[51,w.get_tree_hash(),tender.amount-amount],[85,end],
              *[p.to_program() for p in Offer.calculate_announcements(requests,drivers)]]
        ub=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(tender,asset,w,solution_for_conditions(cond),
            lineage_proof=LineageProof(eve.parent_coin_info,acs.get_tree_hash(),eve.amount))])
        return Offer(requests,sign_bundle(ub,[synthetic]),drivers)
    original=buy()
    kwargs=dict(pool=acquired.next_pool,pool_tip=acquired.successors[0],inventory=(row,),deed=deed,
                original=Offer.from_bytes(bytes(original)),statutes=k['statutes'],statutes_tip=acquired.successors[1],
                registry=k['registry'],registry_tip=acquired.successors[2],collections=k['collections'],vault_tip=tip(v),governance=c['gov'],governance_tip=tip(c['gov_coin']),expires=end)
    return dict(ctx=kwargs,original=original,buy=buy,key=key,sim=sim,cl=cl,v=v,include=include,unspent=unspent,
        acquired=acquired,settled=settled,k=k,deed=deed,held=held,tender=tender,asset=asset,initial_governance=initial_governance,
        stamp=stamped,identity_root=root,bridge_parent=bp)


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-stable-resale'],indirect=True)
async def test_native_stable_reserve_sale(generation):
    z=await prepare_sale_world(generation)
    kwargs,original,buy,key,sim,cl,v,include,unspent,acquired,settled,k,deed,held,tender,asset=(
        z[n] for n in ('ctx','original','buy','key','sim','cl','v','include','unspent','acquired','settled','k','deed','held','tender','asset'))
    with pytest.raises(ValueError,match='eligible vault'):prepare_stable_reserve_sale(**dict(kwargs,original=buy(to=b32(82))))
    with pytest.raises(ValueError,match='governed fee'):prepare_stable_reserve_sale(**dict(kwargs,original=buy(amount=3000000)))
    sale=prepare_stable_reserve_sale(**kwargs)
    sb=sale.bundle_for_wallet
    assert (await cl.push_tx(sb))[0]==Status.FAILED
    auth=signed([sale.receive_authorization],[key])
    final=SpendBundle(sb.coin_spends,AugSchemeMPL.aggregate([sb.aggregated_signature,auth.aggregated_signature]))
    govtip=kwargs['governance_tip']
    gsp,=(sp for sp in final.coin_spends if sp.coin==govtip.coin)
    assert (await cl.push_tx(SpendBundle([sp for sp in final.coin_spends if sp!=gsp],final.aggregated_signature)))[0]==Status.FAILED
    from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
    from solslot_puzzles.generation_governance_reader import reconstruct_governance_successor
    after=reconstruct_economic_successor(sale.pool_tip.parent,acquired.next_pool)
    assert after.action=='STABLE_FOR_RESERVE_DEED' and after.inventory==() and after.successor==sale.pool_tip.coin
    witness=reconstruct_governance_successor(gsp,kwargs['governance'])
    assert witness.action=='UNFUNDED_FOR_RESERVE_SALE' and witness.after.inner()==kwargs['governance'].inner()
    await include(final)
    assert await unspent(sale.buyer_deed.coin) and await unspent(sale.pool_tip.coin)
    assert not await unspent(held) and not await unspent(tender)
    assert (await cl.push_tx(final))[0]!=Status.SUCCESS
    outputs=final.additions()
    balances=[]
    for amt,dst in zip(sale.amounts,sale.destinations,strict=True):
        from tests.reserve_cash_offer_fixture import cat_ph
        coin,=(i for i in outputs if i.puzzle_hash==cat_ph(asset,dst) and i.amount==amt)
        assert await unspent(coin);balances.append(int(coin.amount))
    assert await unspent(Coin(tender.name(),tender.puzzle_hash,uint64(970000)))
    assert balances[0]==3000000 and sum(balances)==3030000
    assert sale.next_pool.economics.economics.total_sols_mojos==acquired.next_pool.economics.economics.total_sols_mojos
    if (path:=os.environ.get('PRIVATE_SALE_RECEIPT')):
        Path(path).write_text(json.dumps(dict(scope='Private generation on local Chia simulator; synthetic stable CAT',
            source=settled.name().hex(),sale=final.name().hex(),numberOfSpends=len(final.coin_spends),deed=deed.launcher_id.hex(),
            fromReserve=held.name().hex(),toVerifiedVault=sale.buyer_deed.coin.name().hex(),buyerVault=v.launcher.hex(),
            paidOriginalOffer=original.name().hex(),admittedAsset=asset.hex(),netBacking=balances[0],
            company=balances[1],sgtRewards=balances[2],buyerChange=970000,solsSupplyUnchanged=True),indent=2)+'\n')


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-stable-resale'],indirect=True)
async def test_governance_refuses_unfunded_attestation_on_actually_funded_collection(generation):
    from tests.test_cash_generation_lineage_private import prepare_mixed_reserve
    from solslot_puzzles.generation_registry import inner_solution
    from chia.wallet.util.compute_additions import compute_additions
    p=await prepare_mixed_reserve(generation)
    g=generation['gov'];gt=tip(generation['gov_coin']);coll=p['plan'].collection_id
    marker=g.funded_key(coll)
    assert marker in g.closed.keys
    old=p['initial_governance'];assert marker not in old.closed.keys
    # The exact sale proof for a just-funded project cannot execute even
    # when a caller bypasses the site and constructs the native spend.
    for proof in (g.closed.proof(marker), old.closed.proof(marker)):
        attempt=gt.spend(inner_solution('UNFUNDED_FOR_RESERVE_SALE',gt.coin,
            [p['claimed'].next_pool.coin.name(),b32(96),coll,proof]))
        with pytest.raises(ValueError):
            compute_additions(attempt)
        assert (await p['cl'].push_tx(SpendBundle([attempt],G2Element())))[0]!=Status.SUCCESS
    assert await p['unspent'](gt.coin)
