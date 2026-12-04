"""Private HTTP -> signed offer -> real Chia consensus -> recovered customer receipt."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace as NS
from secrets import token_urlsafe
import json, os, hashlib
from functools import partial
import pytest
from fastapi import FastAPI
from httpx import ASGITransport,AsyncClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import solution_for_conditions
from chia.wallet.conditions import CreateCoin
from chia.wallet.trading.offer import Offer,OFFER_MOD_HASH
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin,SpendBundle,G2Element
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault
from solslot_api import credential_auth, generation_customer_portfolio_routes as portfolio
from solslot_api.chia_provider import ChiaProviderError
from solslot_api.config import get_settings
from solslot_api.holder_cash_routes import router
from solslot_api.holder_cash import CashDesk,read_reserve,integer
from solslot_api.holder_cash_journal import CashJournal,hx
from solslot_api.generation_chain_evidence import SingletonHistory
from solslot_api.vault_chain_evidence import read_vault_coin
from solslot_api import protocol_admission
from tests.test_cash_generation_lineage_private import prepare_all_cash_reserve,generation,sign_bundle
from tests.test_generation_transactions_native import tip

from holder_testnet_domains import testnet11_simulator_constants as native_network



def signed_file(holder,coin,asset,net,deadline,dest):
    pays=Offer.notarize_payments({asset:[CreateCoin(dest,uint64(net),[dest])]},[coin])
    drivers={i:chia_cat_driver(i) for i in (asset,holder['asset'])}
    conds=[[51,OFFER_MOD_HASH,int(coin.amount)],*[v.to_program() for v in Offer.calculate_announcements(pays,drivers)],[85,deadline]]
    unsigned=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(coin,holder['asset'],holder['wallet'],
                solution_for_conditions(conds),lineage_proof=holder['lineage'])])
    signed=sign_bundle(unsigned,[holder['key']])
    return Offer(pays,WalletSpendBundle(signed.coin_spends,signed.aggregated_signature),drivers)

class Node:
    def __init__(self,p):
        self.sim=p['sim'];self.node=p['cl'];self.pushes=[]
    async def get_network_info_primary(self):
        return {'network_name':'testnet11','success':True}
    async def get_blockchain_state_primary(self):
        peak=self.sim.block_records[-1]
        return {'success':True,'blockchain_state':{'peak':{'height':int(peak.height),'header_hash':hx(peak.header_hash)},
                                           'sync':{'synced':True,'sync_mode':False}}}
    async def get_coin_record_by_name_primary(self,identity):
        r=await self.node.get_coin_record_by_name(bytes32.from_hexstr(identity))
        return {**r.to_json_dict(),'spent':bool(r.spent)} if r else None
    async def get_coin_records_by_puzzle_hash_primary(self,identity,*,include_spent):
        rs=await self.node.get_coin_records_by_puzzle_hash(bytes32.from_hexstr(identity),include_spent_coins=include_spent)
        return [{**r.to_json_dict(),'spent':bool(r.spent)} for r in rs]
    async def get_puzzle_and_solution_primary(self,identity,height):
        sp=await self.node.get_puzzle_and_solution(bytes32.from_hexstr(identity),height);return sp.to_json_dict() if sp else None
    async def observe_exact_protocol_bundle(self,bundle):
        result=await self.node.get_mempool_item_by_tx_id(SpendBundle.from_json_dict(bundle).name())
        return {'status':'MEMPOOL'} if result else None
    async def push_tx_confirmed_in_primary_mempool(self,bundle,*,required_coin_id,required_spend_bundle_id,**kw):
        b=SpendBundle.from_json_dict(bundle);assert hx(b.name())==required_spend_bundle_id and required_coin_id in {hx(c.name()) for c in b.removals()}
        self.pushes.append(b.name()); assert await self.node.push_tx(b)==(MempoolInclusionStatus.SUCCESS,None)
        raise ChiaProviderError('Local fixture intentionally loses the reply after consensus admission')

@pytest.mark.asyncio
@pytest.mark.parametrize(('generation','user_fee'),[('batch-cash',0),('batch-stable-resale',0),('batch-stable-resale',937)],indirect=['generation'])
async def test_cash_http_real_issuance_funded_reserve_and_restart(generation,user_fee,tmp_path,monkeypatch):
    p=await prepare_all_cash_reserve(generation)
    if user_fee:
        from cash_maker_fee_fixture import fund_xch_inputs,signed_fee_offer
        fee_coins=await fund_xch_inputs(p)
    node=Node(p);vault=bytes32.fromhex('78'*32);vault_id=hx(vault);dest=puzzle_hash_for_p2_vault(vault)
    public=bytes(p['holder']['key'].get_g1());owner=hx(public)
    other_id=bytes32.fromhex('79'*32)
    settings=NS(network='testnet11',deployment_generation_id=hx(p['pool'].generation),holder_cash_enabled=True,
        alpha_writes_enabled=True,launch_control_enabled=False,generation_customer_public_origin='https://test.invalid',
        vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,admin_db_path=tmp_path/'admin.sqlite')
    snap=dict(network='testnet11',generationId=settings.deployment_generation_id,vault={'vaultLauncherId':vault_id},
              p2VaultPuzzleHash=hx(dest),owner=owner,authType='chia_bls')
    async def history(state,tip,events=()):
        rec=read_vault_coin(await node.get_coin_record_by_name_primary(hx(tip.coin.name())),tip.coin.name())
        return SingletonHistory(state,rec,(rec,),events,tip.parent)
    ph=await history(p['cr'].after,p['k']['pool'],(p['mixed'],p['cr']))
    sh=await history(generation['parameters'],tip(generation['parameters_coin']))
    reg=await history(generation['registry'],tip(generation['registry_coin']))
    evidence=NS(economic_components={ph.state.component_id:ph,sh.state.component_id:sh},registry=reg,
                  current_records=(ph.current,sh.current,reg.current),tickets=())
    runtime=NS(index=NS(evidence=evidence,anchor=NS(issuance=NS(bindings=lambda:generation["bindings"]))),provider=node,current_vault_snapshot=lambda key:snap)
    monkeypatch.setattr(portfolio,'_runtime',lambda *_:runtime)
    assert p['sim'].defaults.AGG_SIG_ME_ADDITIONAL_DATA==protocol_admission.AGG_SIG_ME_DATA['testnet11']
    def record(id):
        return NS(launcher_id=id,auth_type=1,owner_pubkey=public,owner_evm_address=None)
    monkeypatch.setattr(credential_auth,'require_vault_record',lambda key:record(bytes32.from_hexstr(key)))
    def token(id,scope='vault'):
        return credential_auth.issue_vault_session(settings,credential_auth.VerifiedOwner(owner_key=owner,
                                    auth_type='chia_bls',vault_record=record(id)),scope=scope)[0]
    journal=tmp_path/'cash.sqlite'
    def instance():
        app=FastAPI();app.include_router(router);app.dependency_overrides[get_settings]=lambda:settings
        app.state.holder_cash_desk=CashDesk(CashJournal(journal),reader=partial(read_reserve,admitted_asset=p['asset']),clock=lambda:int(p['sim'].timestamp))
        return app
    current=instance();url=f'/customer/vaults/{vault_id}/holder-actions/cash';ctx={'Origin':'https://test.invalid'}
    async with AsyncClient(transport=ASGITransport(app=current),base_url='https://test.invalid') as web:
        assert (await web.get(url)).status_code==401
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(other_id));assert (await web.get(url)).status_code==403
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(vault,'relay_recovery'));assert (await web.get(url)).status_code==403
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(vault))
        status=await web.get(url);assert status.status_code==200,status.text
        assert status.json()['state']=='available',status.text
        assert status.headers['cache-control']=='no-store'
        assert status.json()['availableMojos']==str(p['cash'].amount)
        assert (await web.post(url+'/quote',json={'tenderMojos':'100000'})).status_code==403
        for tender in [0,True,'0','1.0','-1','00',100000]:
            assert (await web.post(url+'/quote',json={'tenderMojos':tender},headers=ctx)).status_code==422
        assert (await web.post(url+'/quote',json={'tenderMojos':'1801800'},headers=ctx)).status_code==409
        for wrong_fee in [True,-1,37,'00','1.1','-1']:
            assert (await web.post(url+'/quote',json={'tenderMojos':'100000','networkFeeMojos':wrong_fee},headers=ctx)).status_code==422
        assert (await web.post(url+'/quote',json={'tenderMojos':'100000','networkFeeMojos':'18446744073709551616'},headers=ctx)).status_code==409
        fee_terms={'networkFeeMojos':str(user_fee)} if user_fee else {}
        q=await web.post(url+'/quote',json={'tenderMojos':str(p['tender'].amount),**fee_terms},headers=ctx);assert q.status_code==200,q.text;q=q.json()
        assert (int(q['grossMojos']),int(q['netMojos']),int(q['feeMojos']))==(p['gross'],p['parts'][0],sum(p['parts'][1:]))
        assert 'matchingInputs' not in q and q['networkFeeMojos']==str(user_fee)
        exported=(await web.post(url+'/quote',json={'tenderMojos':str(p['tender'].amount),'includeMatchingInputs':True,**fee_terms},headers=ctx)).json()
        assert exported['matchingInputs']['quote']['quoteId']==exported['quoteId']
        assert exported['matchingInputs']['quote']['networkFeeMojos']==str(user_fee)
        assert exported['matchingInputs']['quote']['vaultLauncherId']==vault_id and 'offer' not in exported['matchingInputs']
        assert not node.pushes
        async def review(f):
            return await web.post(url+'/reviews',headers=ctx,json={'quoteId':q['quoteId'],'offer':f.to_bech32()})
        wrong=signed_file(p['holder'],p['tender'],p['asset'],p['parts'][0],q['expiresAt'],bytes32.fromhex('ab'*32))
        assert (await review(wrong)).status_code==409
        f=signed_file(p['holder'],p['tender'],p['asset'],p['parts'][0],q['expiresAt'],dest)
        if user_fee:
            assert (await review(f)).status_code==409
            other=signed_fee_offer(p['holder'],p['tender'],p['asset'],p['parts'][0],q['expiresAt'],dest,fee_coins,user_fee-1)
            assert (await review(other)).status_code==409
            f=signed_fee_offer(p['holder'],p['tender'],p['asset'],p['parts'][0],q['expiresAt'],dest,fee_coins,user_fee)
        bad=Offer(f.requested_payments,WalletSpendBundle(f._bundle.coin_spends,G2Element()),f.driver_dict)
        assert (await review(bad)).status_code==409
        receipt=await review(f);assert receipt.status_code==200,receipt.text;receipt=receipt.json()
        assert not node.pushes and receipt['state']=='prepared'
        assert (await review(f)).json()==receipt
        op=url+'/operations/'+receipt['operationId']
        assert (await web.get(op)).json()['state']=='prepared' and not node.pushes
        asset=await web.get(op+'/portable');assert asset.status_code==200 and asset.headers['cache-control']=='no-store'
        artifact=asset.json();restored=SpendBundle.from_json_dict(artifact['spendBundle'])
        if not user_fee and os.environ.get('CASH_PUBLIC_TEST_SAMPLE'):
            Path(os.environ['CASH_PUBLIC_TEST_SAMPLE']).write_text(json.dumps(dict(artifact,quote=q),indent=2)+'\n')
        matched=Offer.from_bech32(artifact['matchedOffer']);assert matched.is_valid()
        assert bytes(matched.to_valid_spend())==bytes(restored)
        assert sum(int(c.amount) for c in restored.removals())-sum(int(c.amount) for c in restored.additions())==user_fee
        assert artifact['matchedOfferSha256']==hashlib.sha256(artifact['matchedOffer'].encode('ascii')).hexdigest()
        assert hx(restored.name())==receipt['spendBundleId'] and artifact['originalOfferSha256']==hashlib.sha256(f.to_bech32().encode()).hexdigest()
        assert not node.pushes
        assert (await web.get(op.replace(vault_id,hx(other_id))+'/portable')).status_code==403
        out=await web.post(op+'/submit',headers=ctx,json={});assert out.status_code==200,out.text
        assert out.json()['state']=='submitted' and not out.json()['submissionVerified'] and len(node.pushes)==1
    # Simulate restart after admission but before either process has observed or acknowledged the payout.
    async with AsyncClient(transport=ASGITransport(app=instance()),base_url='https://test.invalid') as web:
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(vault))
        replay=await web.post(op+'/submit',json={},headers=ctx);assert replay.status_code==200,replay.text
        assert replay.json()['submissionVerified'] and len(node.pushes)==1
        await p['sim'].farm_block()
        settings.holder_cash_enabled=False
        assert (await web.post(op+'/submit',headers=ctx,json={})).status_code==503
        final=await web.get(op);assert final.status_code==200,final.text;final=final.json()
        assert final['state']=='confirmed' and final['confirmationHeight']==int(p['sim'].block_records[-1].height)
        assert (await web.get(url+'/operations')).json()['operations'][0]==final
        assert (await web.get(url)).json()['state']=='unavailable'
        record=await node.get_coin_record_by_name_primary(final['payoutCoinId'])
        assert not record['spent'] and record['coin']['amount']==p['parts'][0]
        second=next(c for c in p['swept'].bundle.additions() if c.puzzle_hash==p['cash'].puzzle_hash and c.amount==p['cash'].amount)
        assert sum([await p['unspent'](c) for c in (p['cash'],second)])==1
        assert not await p['unspent'](p['othercoin']) and not await p['unspent'](p['tender'])
        assert len(node.pushes)==1
        saved=dict(environment='private Chia consensus simulator and customer HTTP, simulated project and settlement CAT',
              approvedNetwork='simulator',tender=p['tender'].amount,settlementAsset=hx(p['asset']),solsAsset=hx(p['sols']),
              feeAtoms=sum(p['parts'][1:]),netPayoutAtoms=record['coin']['amount'],payoutCoin=final['payoutCoinId'],
              confirmedHeight=final['confirmationHeight'],bundle=final['spendBundleId'],recipientVault=vault_id,
              reserveDeedsRemaining=0,otherCashCoinPreserved=True,broadcasts=len(node.pushes),restarted=True,closedRecovery=True)
        if user_fee:
            assert all([not await p['unspent'](c) for c in fee_coins])
            change,=(c for c in restored.additions() if c.puzzle_hash==p['holder']['wallet'].get_tree_hash() and c.amount==sum(int(v.amount) for v in fee_coins)-user_fee)
            assert await p['unspent'](change)
            saved.update(networkFeeMojos=user_fee,changeMojos=int(change.amount),changeCoin=hx(change.name()))
        outpath=os.environ.get('HOLDER_CASH_FEE_RECEIPT' if user_fee else 'HOLDER_CASH_RECEIPT')
        if outpath:Path(outpath).write_text(json.dumps(saved,indent=2)+'\n')
        print(json.dumps(saved))

@pytest.mark.parametrize('v',['NaN','0','3.0','-1','01','1 ','０','18446744073709551616',[],False])
def test_amount_encoding(v):
    with pytest.raises(ValueError):integer(v)


@pytest.mark.asyncio
@pytest.mark.parametrize("generation",["batch-cash"],indirect=True)
async def test_matched_offer_settles_on_an_independent_node(generation,tmp_path,monkeypatch,capsys):
    from solslot_puzzles.generation_available_cash import prepare_cash_exit
    native=await prepare_all_cash_reserve(generation)
    protected=native["cash"];pool=native["pool"]
    dest=puzzle_hash_for_p2_vault(bytes32.fromhex("8a"*32))
    expiry=int(native["sim"].timestamp)+300
    maker=signed_file(native["holder"],native["tender"],native["asset"],native["parts"][0],expiry,dest)
    assert len(maker.requested_payments[native["asset"]])==1
    # No website or customer journal participates in assembling, signing, or submitting.
    c=prepare_cash_exit(**dict(native["k"],original=maker,expires=expiry))
    assert len(maker.requested_payments[native["asset"]])==1
    from solslot_puzzles.cash_offer_inputs import matching_inputs,match_offline
    vault=bytes32.fromhex("8a"*32); at=int(native["sim"].timestamp); height=int(native["sim"].block_records[-1].height)
    args=native["k"]; tip=args["pool"]; asset=native["asset"]
    q=dict(quoteId=hx(bytes32.fromhex("71"*32)),generationId=hx(pool.generation),vaultLauncherId=hx(vault),poolCoinId=hx(tip.coin.name()),
           cashCoinId=hx(protected.name()),registryCoinId=hx(native["k"]["registry_tip"].coin.name()),destinationPuzzleHash=hx(dest),assetId=hx(asset),solsAssetId=hx(native["sols"]),
           tenderMojos=str(c.tender),grossMojos=str(c.gross),netMojos=str(c.amounts[0]),feeMojos=str(sum(c.amounts[1:])),expiresAt=expiry)
    doc=matching_inputs(q,tip,protected,args["cash_lineage"],args["registry_tip"])
    encoded=maker.to_bech32(); par=dict(expected_pool=tip.launcher_id,expected_vault=vault,now=at,height=height)
    for altered in [dict(doc,network="mainnet"),dict(doc,quote=dict(q,expiresAt=at)),dict(doc,quote=dict(q,netMojos=str(c.amounts[0]+1))),
                    dict(doc,quote=dict(q,vaultLauncherId=q["poolCoinId"])),dict(doc,cashCoin=bytes(tip.coin).hex()),dict(doc,registryCoin=bytes(tip.coin).hex()),dict(doc,schema="solslot.cash-offer-inputs.v1")]:
        with pytest.raises(ValueError):match_offline(altered,encoded,**par)
    with pytest.raises(ValueError):match_offline(doc,encoded,**dict(par,expected_pool=vault))
    off=match_offline(json.loads(json.dumps(doc)),encoded,**par)
    assert bytes(off.bundle)==bytes(c.bundle)
    # Exercise the actual shipped wallet tool, both its normal argument interface and its no-overwrite guarantee.
    import importlib.util, inspect, sys
    from solslot_puzzles import cash_offer_inputs
    script=Path(inspect.getfile(cash_offer_inputs)).resolve().parents[1]/"scripts"/"match_cash_offer.py"
    spec=importlib.util.spec_from_file_location("solslot_cash_match_cli",script)
    cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
    original,snapshot,matched=(tmp_path/n for n in ("original.offer","reserve.json","matched.offer"))
    original.write_text(encoded+"\n");snapshot.write_text(json.dumps(doc))
    monkeypatch.setattr(cli,"time",NS(time=lambda:at))
    monkeypatch.setattr(sys,"argv",[str(script),str(snapshot),str(original),"--pool",hx(tip.launcher_id),"--vault",hx(vault),
                                   "--height",str(height),"--out",str(matched)])
    capsys.readouterr()
    cli.main()
    public_receipt=json.loads(capsys.readouterr().out)
    assert public_receipt["assetId"]==q["assetId"] and public_receipt["recipientVault"]==q["vaultLauncherId"]
    assert public_receipt["netPayoutMojos"]==q["netMojos"] and not public_receipt["submitted"]
    merchant_file=matched.read_text().strip()
    assert original.read_text()==encoded+"\n" and merchant_file==off.matched_offer.to_bech32() and matched.stat().st_mode & 0o777==0o600
    with pytest.raises(SystemExit) as exc:cli.main()
    assert exc.value.code==1 and matched.read_text().strip()==merchant_file
    peer=Offer.from_bech32(merchant_file).to_valid_spend()
    assert peer==c.bundle and all(sp in peer.coin_spends for sp in maker.coin_spends())
    assert await native["cl"].push_tx(peer)==(MempoolInclusionStatus.SUCCESS,None)
    await native["sim"].farm_block()
    payout=next(coin for coin in peer.additions() if coin.amount==native["parts"][0] and coin.puzzle_hash==construct_cat_puzzle(CAT_MOD,native["asset"],dest).get_tree_hash_precalc(dest))
    record=await native["cl"].get_coin_record_by_name(payout.name())
    assert public_receipt["expectedPayoutCoinId"]==hx(payout.name())
    assert public_receipt["spendBundleId"]==hx(peer.name())
    assert record and not record.spent and not await native["unspent"](protected)
    if os.environ.get("CASH_PEER_PROOF"):
        Path(os.environ["CASH_PEER_PROOF"]).write_text(json.dumps(dict(environment="private Chia SpendSim",walletSignedOnce=True,offlineMatcherUsedOriginalOffer=True,officialCommandInterfaceUsed=True,originalOfferUnchanged=True,existingOutputPreserved=True,offlineMatcherTestnet11SignatureValidated=True,publicSnapshotBytes=len(json.dumps(doc)),registryStateBound=True,
            registryCoinConsumed=any(sp.coin.name()==args["registry_tip"].coin.name() for sp in peer.coin_spends),
            matchedOfferMatchesReviewedBytes=True,hostedDatabaseUsed=False,websiteUsed=False,companySignatureUsed=False,
            networkFeeMojos=int(peer.fees()) if hasattr(peer,"fees") else sum(x.amount for x in peer.removals())-sum(x.amount for x in peer.additions()),
            spendBundleId=hx(peer.name()),payoutCoinId=hx(payout.name()),payoutMojos=payout.amount,confirmationHeight=record.confirmed_block_index),indent=2)+"\n")
