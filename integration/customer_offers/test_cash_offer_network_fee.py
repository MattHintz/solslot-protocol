"""An exact Testnet11-domain original wallet fee accompanies a private native reserve settlement."""
import hashlib
import importlib.util
import sys
from types import SimpleNamespace
import json
import os
from pathlib import Path

import pytest
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import AugSchemeMPL
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.cash_offer_inputs import hx, match_offline, matching_inputs, verify_cash_offer_network_fee
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault
from tests.test_cash_generation_lineage_private import generation, prepare_all_cash_reserve
from cash_maker_fee_fixture import fund_xch_inputs, signed_fee_offer
from holder_testnet_domains import testnet11_simulator_constants as native_network


@pytest.mark.asyncio
@pytest.mark.parametrize('generation', ['batch-cash','batch-stable-resale'], indirect=True)
async def test_original_wallet_xch_fee_with_native_confirmation(generation,tmp_path,monkeypatch,capsys):
    p = await prepare_all_cash_reserve(generation)
    xs = await fund_xch_inputs(p); fee = 937
    pool = p['k']['pool']; registry = p['k']['registry_tip']; asset = p['asset']
    vault = bytes32.from_hexstr('8a'*32); dest = puzzle_hash_for_p2_vault(vault)
    now = int(p['sim'].timestamp); deadline = now+300
    height = int(p['sim'].block_records[-1].height)
    q = dict(quoteId=hx(bytes32.from_hexstr('71'*32)),generationId=hx(p['pool'].generation),
        vaultLauncherId=hx(vault),poolCoinId=hx(pool.coin.name()),cashCoinId=hx(p['cash'].name()),
        registryCoinId=hx(registry.coin.name()),destinationPuzzleHash=hx(dest),assetId=hx(asset),
        solsAssetId=hx(p['sols']),tenderMojos=str(p['tender'].amount),grossMojos=str(p['gross']),
        netMojos=str(p['parts'][0]),feeMojos=str(sum(p['parts'][1:])),expiresAt=deadline)
    doc = matching_inputs(q,pool,p['cash'],p['k']['cash_lineage'],registry)
    par = dict(expected_pool=pool.launcher_id,expected_vault=vault,now=now,height=height)
    argv = (p['holder'],p['tender'],asset,p['parts'][0],deadline,dest,xs)
    change_ph = p['holder']['wallet'].get_tree_hash()
    maker = signed_fee_offer(*argv,fee)
    file = maker.to_bech32()
    reviewed = verify_cash_offer_network_fee(maker,fee,expected_change_puzzle_hash=change_ph)
    assert reviewed.network_fee_mojos==fee and set(reviewed.fee_coin_ids)=={x.name() for x in xs}
    assert reviewed.change is not None and reviewed.change.amount==7063 and reviewed.change.puzzle_hash==change_ph
    for wrong in (0,938,-1,True,'937',2**64):
        with pytest.raises(ValueError): match_offline(doc,file,**par,expected_network_fee_mojos=wrong)
    with pytest.raises(ValueError,match='change destination'):
        match_offline(doc,file,**par,expected_network_fee_mojos=fee,expected_change_puzzle_hash=dest)
    for invalid,rule in ((dict(reserve_fee=False),'Reserved and actual'),
                         (dict(bind=False),'not bound'), (dict(omit_sibling_binding=True),'not bound')):
        with pytest.raises(ValueError,match=rule):
            match_offline(doc,signed_fee_offer(*argv,fee,**invalid).to_bech32(),**par,expected_network_fee_mojos=fee)
    # An exact-input fee needs no change output at all. It cannot pass a request for a change address.
    exact=signed_fee_offer(*argv,8000)
    exact_review=verify_cash_offer_network_fee(exact,8000)
    assert exact_review.change is None
    with pytest.raises(ValueError,match='change destination'):
        verify_cash_offer_network_fee(exact,8000,expected_change_puzzle_hash=change_ph)
    assert match_offline(doc,exact.to_bech32(),**par,expected_network_fee_mojos=8000).matched_offer.fees()==8000
    fake = AugSchemeMPL.sign(AugSchemeMPL.key_gen(b'test'*8),b'wrong-signature')
    bad = Offer(maker.requested_payments,WalletSpendBundle(maker._bundle.coin_spends,fake),maker.driver_dict)
    with pytest.raises(ValueError):
        match_offline(doc,bad.to_bech32(),**par,expected_network_fee_mojos=fee)
    with pytest.raises(ValueError,match='differs from the saved review'):
        match_offline({**doc,'quote':{**q,'networkFeeMojos':'938'}},file,**par,expected_network_fee_mojos=fee)
    doc=matching_inputs({**q,'networkFeeMojos':str(fee)},pool,p['cash'],p['k']['cash_lineage'],registry)
    assert doc['quote']['networkFeeMojos']=='937'
    submitted = match_offline(doc,file,**par,expected_network_fee_mojos=fee,expected_change_puzzle_hash=change_ph)
    assert maker.to_bech32()==file and submitted.bundle.aggregated_signature==maker._bundle.aggregated_signature
    script=Path(__file__).resolve().parents[2]/'scripts'/'match_cash_offer.py'
    module_spec=importlib.util.spec_from_file_location('cash_offer_fee_command',script)
    cli=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(cli)
    snapshot,src,ready=[tmp_path/s for s in ('reserve.json','original.offer','matched.offer')]
    snapshot.write_text(json.dumps(doc));src.write_text(file+'\n')
    monkeypatch.setattr(cli,'time',SimpleNamespace(time=lambda:now))
    cli_args=[str(script),str(snapshot),str(src),'--pool',hx(pool.launcher_id),'--vault',hx(vault),
              '--height',str(height),'--out',str(ready)]
    monkeypatch.setattr(sys,'argv',cli_args)
    with pytest.raises(SystemExit):cli.main()
    assert not ready.exists()
    monkeypatch.setattr(sys,'argv',[*cli_args,'--network-fee-mojos',str(fee),'--change-puzzle-hash',hx(change_ph)])
    capsys.readouterr();cli.main()
    reported=json.loads(capsys.readouterr().out)
    assert reported['networkFeeMojos']==str(fee) and reported['submitted'] is False
    assert ready.read_text().strip()==submitted.matched_offer.to_bech32() and src.read_text()==file+'\n'
    peer=Offer.from_bech32(ready.read_text().strip()).to_valid_spend()
    assert bytes(peer)==bytes(submitted.bundle)
    spend_ids={s.coin.name() for s in peer.coin_spends}
    assert {pool.coin.name(),registry.coin.name(),p['cash'].name(),p['tender'].name(),*[x.name() for x in xs]}<=spend_ids
    assert sum(c.amount for c in peer.removals())-sum(c.amount for c in peer.additions())==fee
    assert await p['cl'].push_tx(peer)==(MempoolInclusionStatus.SUCCESS,None)
    await p['sim'].farm_block()
    payoutph=construct_cat_puzzle(CAT_MOD,asset,dest).get_tree_hash_precalc(dest)
    [payout]=[c for c in peer.additions() if c.puzzle_hash==payoutph and c.amount==p['parts'][0]]
    payout_row=await p['cl'].get_coin_record_by_name(payout.name())
    change_row=await p['cl'].get_coin_record_by_name(reviewed.change.name())
    assert not payout_row.spent and not change_row.spent and payout_row.confirmed_block_index==change_row.confirmed_block_index
    for c in (*xs,p['cash'],p['tender'],registry.coin,pool.coin):
        r=await p['cl'].get_coin_record_by_name(c.name());assert r.spent and r.spent_block_index==payout_row.confirmed_block_index
    summary=dict(environment='Private Chia SpendSim using official Testnet11 signature domains',
       poolVersion=p['cr'].after.config().pool_puzzle_version, signedOriginalOfferSha256=hashlib.sha256(file.encode('ascii')).hexdigest(),
       feeInputs=[dict(id=hx(c.name()),mojos=str(c.amount)) for c in xs],networkFeeMojos=str(fee),
       changeCoinId=hx(change_row.coin.name()),changeMojos=str(change_row.coin.amount),changePuzzleHash=hx(change_ph),
       platformFeeSettlementCATAtoms=q['feeMojos'],netPayoutSettlementCATAtoms=str(payout.amount),payoutCoinId=hx(payout.name()),
       completedBundleId=hx(peer.name()),registryInputId=hx(registry.coin.name()),newSignaturesRequired=0,
       confirmedHeight=int(payout_row.confirmed_block_index),publicBroadcast=False)
    if os.environ.get('CASH_WALLET_FEE_PROOF_DIR'):
        path=Path(os.environ['CASH_WALLET_FEE_PROOF_DIR'])/f"cash-maker-fee-v{summary['poolVersion']}.json"
        path.write_text(json.dumps(summary,indent=2)+'\n')
        if summary['poolVersion']==9:
            vector=dict(environment=summary['environment'],snapshot=doc,originalOffer=file,matchedOffer=ready.read_text().strip(),
                        bundle=peer.to_json_dict(),summary=summary,vault=hx(vault),pool=hx(pool.launcher_id),now=now,height=height)
            (path.parent/'cash-maker-fee-portable-sample.json').write_text(json.dumps(vector,indent=2)+'\n')
    print(json.dumps(summary))
