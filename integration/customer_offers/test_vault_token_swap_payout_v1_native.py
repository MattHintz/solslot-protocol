"""New, explicitly selected settlement destination; successful Chia SpendSim proof.

This follows the very same deed from a primary reserve acquisition, through a
verified holder purchase, back into the reserve, and the resulting issued SOLS
through a regular transfer. No remote node, real funds, or user keys.
"""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace as NS
import json
import os
import pytest
from chia.consensus.condition_tools import conditions_dict_for_solution,pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH,lineage_proof_for_coinsol,launch_conditions_and_coinsol
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_synthetic_public_key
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
from solslot_puzzles.generation_sols_reserve import merge_reserve
from solslot_puzzles.vault_token_swap_payout_v1 import MODE,payout_from_settlement
from solslot_puzzles.vault_token_transfers import token_receive_inner,token_input_from_parent,token_output_hash,build_vault_token_send
from solslot_api.generation_deed_swap import prepare_native_deposit,prepare_buyer_fee_spend
from solslot_api.generation_customer_vault import CurrentCustomerVault
from solslot_api.generation_deed_swap_wallet import transferable_payout_fields,BuyerSelection,WalletReturn,_returned_bundle
from solslot_api.sols_swap_funding import public_spend,digest
from solslot_api.sols_swaps import _unsigned_protocol_evidence_json
from solslot_api.faucet import AGG_SIG_ME_DATA
from tests.test_generation_registry_native import Singleton,b32
from tests.test_generation_primary_batch_native import generation,prepare
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_governance_native import push
from tests.test_generation_mint_native import edition_for
from tests.test_reserve_purchase_then_funded_claim_native import stamped_policy


def hx(value):
    return '0x'+bytes(value).hex()


class History:
    def __init__(self,state,current,transitions):
        self.state,self.current,self.transitions=state,current,transitions
    def verified_tip(self,launcher,inner):
        assert launcher==self.current.launcher_id and self.current.inner==inner
        return self.current.validate()


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch','batch-revenue'],indirect=True)
async def test_new_deed_swap_delivers_onward_spendable_sols(stamped_policy,generation,tmp_path):
    c=generation
    cl=c['client'];sim=c['sim'];acs=Program.to(1);pool=c['pool']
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

    pool=replay.after; pool_tip=acquired.successors[0].advanced(ps,pool.inner())
    st=acquired.successors[1];rt=acquired.successors[2]
    st=st.advanced(next(s for s in tx.coin_spends if s.coin==st.coin),st.inner)
    rt=rt.advanced(next(s for s in tx.coin_spends if s.coin==rt.coin),rt.inner)
    v.advance(next(s for s in tx.coin_spends if s.coin==v.coin),v.inner)
    asset=pool.config().permanent_rules.sols_tail_hash
    reserve_ph=token_output_hash(pool.config().reserve_puzzle_hash,asset)
    recs=await cl.get_coin_records_by_puzzle_hash(reserve_ph,include_spent_coins=False)
    reserve_coins=[r.coin for r in recs]
    assert sum(int(coin.amount) for coin in reserve_coins)==pool.economics.economics.reserve_sols_mojos
    async def parent(coin):
        r=await cl.get_coin_record_by_name(coin.parent_coin_info)
        return await cl.get_puzzle_and_solution(coin.parent_coin_info,r.spent_block_index)
    if len(reserve_coins)>1:
        lines=[token_input_from_parent(i,asset,await parent(i)).lineage for i in reserve_coins]
        reserve,_,spends,_=merge_reserve(config=pool.config(),coins=reserve_coins,lineages=lines)
        await include(SpendBundle(list(spends),G2Element()))
    else:
        reserve,=reserve_coins
    rp=await parent(reserve)
    ph=History(pool,pool_tip,(replay,)); sh=History(k['statutes'],st,(NS(statute_kind='COLLECTION',statute_records=k['collections']),))
    rh=History(k['registry'],rt,()); mh=NS(state=c['mint'].minted(edition),transitions=[NS(edition=edition,before=c['mint'])])
    evidence=NS(economic_components={'pool':ph,'statutes':sh,'mint':mh},registry=rh)
    v_rec=await cl.get_coin_record_by_name(v.coin.name())
    stamp_rec=await cl.get_coin_record_by_name(stamped.vault_spend.coin.name())
    cust=CurrentCustomerVault(pool.generation,v.launcher,v.coin,v.inner,root,int(v_rec.confirmed_block_index),
        vtip.coin.name(),stamped.bridge.coin_spend.coin.name(),int(stamp_rec.spent_block_index),v.parent)
    fee_ph=puzzle_for_synthetic_public_key(key.get_g1()).get_tree_hash()
    fee_origin=next(r.coin for r in await cl.get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False) if r.coin.amount>10000000)
    fee_coin=Coin(fee_origin.name(),fee_ph,uint64(10000000))
    await push(c,[make_spend(fee_origin,acs,Program.to([[51,fee_ph,fee_coin.amount],[51,acs.get_tree_hash(),fee_origin.amount-fee_coin.amount]]))])
    t=int(sim.timestamp);expires=t+300
    args=dict(evidence=evidence,vault=cust,held=result.delivered,mint_history=mh,edition=edition,mint_row=offset,
        reserve_coin=reserve,reserve_parent=rp,now=t,expires=expires)
    old,old_candidate=prepare_native_deposit(**args)
    receipt,candidate=prepare_native_deposit(**args,payout_mode=MODE)
    same_again,identical=prepare_native_deposit(**args,payout_mode=None)
    assert old==same_again and bytes(old_candidate.coin_spends[0])==bytes(identical.coin_spends[0])
    assert old.counterparty_puzzle_hash==puzzle_for_vault_sols_inner(config=pool.config(),vault_launcher_id=v.launcher).get_tree_hash()
    assert receipt.counterparty_puzzle_hash==token_receive_inner(tip(v)).get_tree_hash()!=old.counterparty_puzzle_hash
    assert candidate.candidate_hash!=old_candidate.candidate_hash and receipt.operation_hash!=old.operation_hash
    assert receipt.deed_to_sols_quote==old.deed_to_sols_quote
    with pytest.raises(ValueError,match='Unknown swap payout mode'): prepare_native_deposit(**args,payout_mode='address_override')
    with pytest.raises(ValueError): payout_from_settlement(old,candidate)
    actual_asset,paid=payout_from_settlement(receipt,candidate);assert actual_asset==asset
    fee=2
    def add_fee(r,can):
        return prepare_buyer_fee_spend(r,can,payer_coin=fee_coin,public_key=key.get_g1(),key_kind='synthetic',fee_mojos=fee)
    oldtx=signed([*old_candidate.coin_spends,add_fee(old,old_candidate)],[key])
    fee_spend=add_fee(receipt,candidate);spends=[*candidate.coin_spends,fee_spend]
    st0,why=await cl.push_tx(SpendBundle(spends,oldtx.aggregated_signature))
    assert st0==Status.FAILED and why.name=='BAD_AGGREGATE_SIGNATURE'
    selected=signed(spends,[key]);await include(selected)
    paid_rec=await cl.get_coin_record_by_name(paid.name());held_rec=await cl.get_coin_record_by_name(result.delivered.coin.name())
    reserve_deed=await cl.get_coin_record_by_name(receipt.record.custody_coin_id)
    assert int(held_rec.spent_block_index)==int(paid_rec.confirmed_block_index)==int(reserve_deed.confirmed_block_index)>0
    assert await unspent(paid) and not reserve_deed.spent
    settlement=candidate.coin_spends[candidate.spend_roles.index('sols_settlement')]
    vault_spend=candidate.coin_spends[candidate.spend_roles.index('vault')]
    successor=tip(v).advanced(vault_spend,v.inner);assert await unspent(successor.coin)
    destination=fee_ph
    amount=int(paid.amount)//3
    move=build_vault_token_send(vault=successor,inputs=[token_input_from_parent(paid,asset,settlement)],asset_id=asset,
        destination_inner_hash=destination,amount=amount,fee_mojos=0,timestamp=int(sim.timestamp))
    sent=signed(list(move.spend_bundle.coin_spends),[key]);await include(sent)
    assert not await unspent(paid) and await unspent(move.recipient_coin) and await unspent(move.asset_change_coin)
    assert not (await cl.get_coin_record_by_name(receipt.record.custody_coin_id)).spent
    # A normal CAT send can also enter the old exact Offer custody for this
    # verified vault, as a new coin. This does not change any older coin.
    change_parent=next(sp for sp in sent.coin_spends if sp.coin.name()==move.asset_change_coin.parent_coin_info)
    port=build_vault_token_send(vault=move.successor,inputs=[token_input_from_parent(move.asset_change_coin,asset,change_parent)],
        asset_id=asset,destination_inner_hash=old.counterparty_puzzle_hash,amount=move.asset_change,fee_mojos=0,timestamp=int(sim.timestamp))
    ported=signed(list(port.spend_bundle.coin_spends),[key]);await include(ported)
    assert await unspent(port.recipient_coin) and not await unspent(move.asset_change_coin)
    assert port.recipient_coin.puzzle_hash==puzzle_for_vault_sols_cat(config=pool.config(),vault_launcher_id=v.launcher).get_tree_hash()
    with pytest.raises(ValueError,match='does not match this vault'):
        token_input_from_parent(port.recipient_coin,asset,next(s for s in ported.coin_spends if s.coin.name()==port.recipient_coin.parent_coin_info)).check(token_receive_inner(tip(v)))
    assert (await cl.push_tx(selected))[0]==Status.FAILED
    optional=transferable_payout_fields(receipt,candidate);ev=_unsigned_protocol_evidence_json(candidate,'testnet11')
    wire=dict(network='testnet11',generationId=hx(pool.generation),vaultLauncherId=hx(v.launcher),deedLauncherId=hx(row.deed_launcher_id),
        operationHash=hx(receipt.operation_hash),expiresAt=expires,payoutSolsMojos=str(paid.amount),backingMojos=str(candidate.required_backing_mojos),**optional)
    preview=dict(**wire,transferablePayoutAvailable=True,buyerWalletReady=True,state='PREVIEW',walletProof={'reserveCoinId':hx(reserve.name()),'evidence':ev})
    review=dict(**wire,vaultCoinId=hx(v.coin.name()),owner=hx(public),authType='chia_bls',feeCoinId=hx(fee_coin.name()),feePublicKey=hx(public),publicKeyKind='synthetic',feeMojos=str(fee),feeCapMojos=str(fee),feeCoinPuzzleHash=hx(fee_ph),feeCoinAmountMojos=str(fee_coin.amount),changeMojos=str(int(fee_coin.amount)-candidate.required_backing_mojos-fee),changePuzzleHash=hx(fee_ph),evidence=ev,feeSpend=public_spend(fee_spend))
    review_hash=digest(review)
    pairs=[(p,m) for s in spends for p,m in pkm_pairs_for_conditions_dict(conditions_dict_for_solution(s.puzzle_reveal,s.solution,11_000_000_000),s.coin,AGG_SIG_ME_DATA['testnet11'])]
    assert all(p==key.get_g1() for p,_ in pairs) and pairs
    t11=AugSchemeMPL.aggregate([AugSchemeMPL.sign(key,m) for _,m in pairs])
    assert AugSchemeMPL.aggregate_verify([p for p,_ in pairs],[m for _,m in pairs],t11)
    returned=_returned_bundle(review,WalletReturn.model_validate({'reviewHash':review_hash,'aggregatedSignature':hx(t11)}))
    assert list(returned.coin_spends)==spends and returned.aggregated_signature==t11
    from solslot_api.generation_deed_swap_review import verify_signed_native_deposit
    validated=verify_signed_native_deposit(receipt,candidate,returned,registry=NS(registry=rh.state,registry_tip=rt),
        payer_coin=fee_coin,public_key=key.get_g1(),key_kind='synthetic',fee_mojos=fee,height=int(paid_rec.confirmed_block_index),peak_time=t)
    assert validated==returned
    context=dict(generationId=hx(pool.generation), poolLauncherId=hx(pool.launcher_id), registryLauncherId=hx(rh.state.launcher_id),
        statutesLauncherId=hx(sh.state.launcher_id), poolCoinId=hx(pool_tip.coin.name()), registryCoinId=hx(rt.coin.name()),statutesCoinId=hx(st.coin.name()),
        reserveCoinId=hx(reserve.name()),vaultLauncherId=hx(v.launcher),vaultCoinId=hx(v.coin.name()),ownerPublicKey=hx(public),authType='chia_bls',
        deedLauncherId=hx(result.delivered.launcher_id),deedCoinId=hx(result.delivered.coin.name()),collectionId=hx(edition.collection),
        operationHash=hx(receipt.operation_hash),expiresAt=expires,payoutSolsMojos=str(paid.amount),backingMojos=str(candidate.required_backing_mojos),**optional)
    payer=dict(coinId=hx(fee_coin.name()),puzzleHash=hx(fee_ph),amount=str(fee_coin.amount),feeMojos=str(fee),maximumFeeMojos=str(fee))
    selection=BuyerSelection.model_validate(dict(feeCoinId=hx(fee_coin.name()),feePublicKey=hx(public),publicKeyKind='synthetic',
        feeMojos=str(fee),feeCapMojos=str(fee),expiresAt=expires,payoutMode=MODE)).model_dump(by_alias=True,exclude_none=True)
    for s in [preview,review]:
        assert s['payoutMode']==MODE and s['payoutInnerPuzzleHash']==hx(token_receive_inner(tip(v)).get_tree_hash()) and s['payoutAssetId']==hx(asset)
    proof=dict(environment='Chia SpendSim. All keys, deeds, fees and coins are synthetic.',
      confirmed_swap_height=int(paid_rec.confirmed_block_index),swap_bundle=hx(selected.name()),original_deed_launcher=hx(row.deed_launcher_id),reserve_deed_coin=hx(receipt.record.custody_coin_id),
      previous_restricted_operation=hx(old.operation_hash),previous_restricted_inner=hx(old.counterparty_puzzle_hash),
      transferable_operation=hx(receipt.operation_hash),authenticated_new_vault_inner=hx(receipt.counterparty_puzzle_hash),
      transferable_sols_paid=int(paid.amount),transferable_sols_coin=hx(paid.name()),minted_new_sols=int(candidate.required_backing_mojos),
      onward_send_bundle=hx(sent.name()),onward_recipient_coin=hx(move.recipient_coin.name()),onward_amount=amount,onward_change=move.asset_change,
      onward_confirmed_height=int((await cl.get_coin_record_by_name(move.recipient_coin.name())).confirmed_block_index),
      old_signature_rejected=why.name,default_review_byte_compatible=True,pool_version=pool.config().pool_puzzle_version,
      deposit_to_original_exchange_custody_bundle=hx(ported.name()),deposit_to_original_exchange_custody_amount=port.recipient_coin.amount,
      deposit_to_original_exchange_custody_coin=hx(port.recipient_coin.name()),original_custody_cannot_be_spent_as_transferable=True,
      browserFixture={'context':context,'payer':payer,'selection':selection,'funding':public_spend(fee_spend),'checkedAt':t,'preview':preview,'walletReview':{'reviewHash':review_hash,'stage':'AWAITING_WALLET','transactionId':None,'review':review},'aggregateSignature':hx(t11),'signedBundleId':hx(returned.name()),'simulatorSignature':hx(selected.aggregated_signature),'signatureDomainNote':'Browser sample uses Testnet11; SpendSim fixture runs its default consensus domain.'})
    out=Path(os.environ.get('SOLSLOT_NATIVE_PROOF_DIR',tmp_path))/('native-deed-swap.json' if pool.config().pool_puzzle_version==7 else 'native-deed-swap-v6.json')
    out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(proof,indent=2)+'\n')
