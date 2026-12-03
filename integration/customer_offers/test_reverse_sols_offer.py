from dataclasses import replace
from pathlib import Path
import os,json,sys
import pytest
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
from tests.test_generation_primary_batch_native import generation,prepare,sign_bundle
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_governance_native import push
from tests.test_generation_mint_native import edition_for
from solslot_api.faucet import AGG_SIG_ME_DATA

from holder_testnet_domains import testnet11_simulator_constants as native_network

@pytest.fixture(autouse=True)
def domain(monkeypatch,native_network):
    import tests.test_sols_swap_v4_driver as src
    vals=[AugSchemeMPL.key_gen(bytes([v])*32) for v in (111,112,113)]
    policy=make_bridge_policy_hash([bytes(v.get_g1()) for v in vals],2)
    monkeypatch.setattr(src,'RULES',replace(src.RULES,zkpassport_policy_hash=policy))

@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-cash','batch-stable-resale'],indirect=True)
async def test_original_deed_for_verified_holder_sols(generation,tmp_path,monkeypatch):
    c=generation;cl=c['client'];sim=c['sim'];acs=Program.to(1);pool=c['pool']
    anchor=None
    if pool.config().pool_puzzle_version==9:
        from solslot_api.generation_chain_evidence import GenerationChainAnchor
        anchor=GenerationChainAnchor(c['issuance_plan'],c['registry'],c['gov'],(c['parameters'],c['mint'],c['pool']))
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
    if pool.config().pool_puzzle_version==9:
        with pytest.raises(ValueError,match='funding witness'):prepare_exchange(**kw)
        kw.update(governance=c['gov'],governance_tip=acquired.funding_tip)
    result=prepare_exchange(**kw);sp=list(result.candidate.coin_spends)
    assert await unspent(deed.coin) and await unspent(tender)
    assert (await cl.push_tx(SpendBundle(sp,G2Element())))[0]!=Status.SUCCESS
    if pool.config().pool_puzzle_version==9:
        gov_role=result.candidate.spend_roles.index('funding_registry')
        without=sp[:gov_role]+sp[gov_role+1:]
        assert (await cl.push_tx(signed(without,[key])))[0]!=Status.SUCCESS
        from reverse_sols_http import exercise
        tx=await exercise(anchor=anchor,c=c,k=k,pool=pool,acquired=acquired,inv=inv,edition=edition,v=v,public=public,key=key,selected=tender,exact=exact,deed=deed,monkeypatch=monkeypatch,tmp_path=tmp_path)
    else:
        tx=signed(sp,[key]);await include(tx)
    from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
    ps=next(i for i in tx.coin_spends if i.coin==acquired.successors[0].coin)
    replay=reconstruct_economic_successor(ps,pool)
    assert replay.action=='SOLS_TO_DEED' and all(r.deed_launcher_id!=deed.launcher_id for r in replay.inventory)
    assert not await unspent(deed.coin) and not await unspent(tender)
    assert await unspent(result.delivered.coin) and await unspent(result.change) and all([await unspent(x) for x in result.credit])
    assert result.delivered.launcher_id==row.deed_launcher_id and result.delivered.inner==puzzle_for_p2_vault(v.launcher)
    assert sum(x.amount for x in result.credit)+result.change.amount==tender.amount and (await cl.push_tx(tx))[0]!=Status.SUCCESS
