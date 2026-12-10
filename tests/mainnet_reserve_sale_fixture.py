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
from tests.mainnet_primary_actions_fixture import prepare,sign_bundle
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_governance_native import push

async def prepare_sale_world(generation):
    """Return the genuine unfunded reserve, original signed offer and verified vault before any sale."""
    initial_governance=generation['gov']
    c=generation;cl=c['client'];sim=c['sim'];acs=Program.to(1);pool=c['pool'];asset=pool.cash_asset
    async def include(bundle):
        result=await cl.push_tx(bundle)
        assert result==(Status.SUCCESS,None),result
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
    inner=vault_inner(network="mainnet",**vp);conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    conditions.append(Program.to([51,acs.get_tree_hash(),origin.amount-1]))
    await push(c,[make_spend(origin,acs,Program.to(conditions)),launch,
        make_spend(bp,acs,Program.to([[51,bridge,1],[51,acs.get_tree_hash(),bp.amount-1]]))])
    v=Singleton(inner,launch);root=b32(30);now=int(sim.timestamp)
    stamped=build_generation_identity_bundle(bridge_parent_id=bp.name(),bridge_amount=1,validator_pubkeys=pubs,threshold=2,
        signer_indices=(0,1),vault_coin=v.coin,vault_launcher_id=v.launcher,owner_pubkey_bytes=public,auth_type=1,
        members_merkle_root=vp['members_merkle_root'],pool_launcher_id=pool.launcher_id,new_identity_attest_root=root,
        attestation_leaf_hash=root,scoped_nullifier=b32(60),nullifier_type=1,service_scope_hash=b32(62),
        service_subscope_hash=b32(63),proof_timestamp=now,current_timestamp=now,lineage_proof=lineage_proof_for_coinsol(v.parent),signature_data=b'',network='mainnet')
    await include(signed(list(stamped.spend_bundle.coin_spends),[key,*validators]))
    v.advance(stamped.vault_spend,vault_inner(network='mainnet',**vp,identity_attest_root=root))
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
