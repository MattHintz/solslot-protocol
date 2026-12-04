"""Authenticated holder HTTP -> original Chia offer + separate vault receipt -> native settlement."""
import json,os,time
from pathlib import Path
from types import SimpleNamespace as NS
from secrets import token_urlsafe

from fastapi import FastAPI
from httpx import AsyncClient,ASGITransport
import pytest
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.wallet.trading.offer import Offer
from chia_rs import G2Element,SpendBundle
from chia_rs.sized_bytes import bytes32
from solslot_api import credential_auth,generation_customer_portfolio_routes as portfolio,protocol_admission,holder_reserve_sale as sale
from solslot_api.config import get_settings
from solslot_api.generation_chain_evidence import SingletonHistory
from solslot_api.holder_cash_journal import hx
from solslot_api.holder_reserve_sale_routes import router
from solslot_api.vault_chain_evidence import read_vault_coin
from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
from solslot_puzzles.generation_stable_reserve_sale import prepare_stable_reserve_sale
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault
from tests.test_stable_reserve_sale_private import prepare_sale_world,generation,signed,tip
from test_holder_cash_http import Node

from holder_testnet_domains import testnet11_simulator_constants as native_network


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-stable-resale'],indirect=True)
async def test_portable_reserve_sale(generation,tmp_path,monkeypatch):
    from solslot_api.generation_chain_evidence import GenerationChainAnchor,resolve_generation_chain
    from dataclasses import replace
    anchor=GenerationChainAnchor(generation['issuance_plan'],generation['registry'],generation['gov'],
        (generation['parameters'],generation['mint'],generation['pool']))
    with pytest.raises(ValueError):
        replace(anchor,governance=replace(generation['gov'],reserve_status=False))
    with pytest.raises(ValueError,match='incomplete'):
        replace(anchor,economic_components=())
    p=await prepare_sale_world(generation);ctx=p['ctx'];v=ctx['vault_tip'];vk=hx(v.launcher_id);g=hx(ctx['pool'].generation)
    pub=bytes(p['key'].get_g1());owner=hx(pub)
    class LocalNode(Node):
        async def get_fee_estimate(self,**kw):
            assert kw['require_primary'] and kw['target_times']==[300]
            return dict(target_times=[300],estimates=[0],full_node_synced=True,peak_height=int(self.sim.block_height),
                mempool_size=0,mempool_max_size=10000000000,last_peak_timestamp=int(self.sim.timestamp),
                node_time_utc=int(self.sim.timestamp))
    node=LocalNode(p)
    e=await resolve_generation_chain(anchor,provider=node)
    # An authenticated V9 sale reads the funding marker out of the confirmed governance singleton.
    # It must not replay the entire funding history again on every opening of the same order.
    from solslot_puzzles import generation_reserve_funding_reader as funded_reader
    async def no_second_replay(**_):raise AssertionError("unexpected second full governance replay for a V9 sale")
    monkeypatch.setattr(funded_reader,"read_confirmed_reserve_claims",no_second_replay)
    settings=NS(network='testnet11',deployment_generation_id=g,reserve_sales_enabled=True,holder_cash_asset_id=hx(p['asset']),
        alpha_writes_enabled=True,launch_control_enabled=False,generation_customer_public_origin='https://test.invalid',
        vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,admin_db_path=tmp_path/'admin')
    # The wallet fixture issued a real three-validator identity stamp. The outer deployment registrar is local.
    from solslot_api.generation_customer_launch import CustomerLaunchBindings
    bindings=CustomerLaunchBindings(ctx['pool'].generation,anchor.issuance.preparation_manifest_hash,ctx['pool'].launcher_id,
        ctx['pool'].permanent.permanent_rules.zkpassport_policy_hash,ctx['pool'].permanent.vault_v2_mod_hash).validate()
    publicvault=(await sale.resolve_native_identity_vault(bindings=bindings,launcher=v.launcher_id,provider=node)).public()
    assert publicvault['identityVerified'] and publicvault['bridgeCoinId']==hx(next(sp.coin.name() for sp in p['stamp'].spend_bundle.coin_spends if sp.coin.puzzle_hash==bindings.bridge_policy))
    snap=dict(network='testnet11',generationId=g,vault=publicvault,p2VaultPuzzleHash=hx(puzzle_hash_for_p2_vault(v.launcher_id)),authType='chia_bls',owner=owner)
    rt=NS(provider=node,settings=settings,index=NS(evidence=e,anchor=anchor),
          current_vault_snapshot=lambda _:snap)
    monkeypatch.setattr(portfolio,'_runtime',lambda *_:rt)
    monkeypatch.setattr(sale,'current_customer_launch_bindings',lambda *a,**k:bindings)
    domain=p['sim'].defaults.AGG_SIG_ME_ADDITIONAL_DATA
    assert domain==protocol_admission.AGG_SIG_ME_DATA['testnet11']
    # Primary admission time is the simulator's advancing clock. Wallet cookie time uses its own real clock.
    monkeypatch.setattr(protocol_admission,'time',NS(time=lambda:float(p['sim'].timestamp)))
    def record(key):return NS(launcher_id=key,auth_type=1,owner_pubkey=pub,owner_evm_address=None)
    monkeypatch.setattr(credential_auth,'require_vault_record',lambda key:record(bytes32.from_hexstr(key)))
    def cookie(key):
        return credential_auth.issue_vault_session(settings,credential_auth.VerifiedOwner(owner_key=owner,auth_type='chia_bls',vault_record=record(key)),scope='vault')[0]
    def app():
        a=FastAPI();a.include_router(router);a.dependency_overrides[get_settings]=lambda:settings
        a.state.holder_reserve_sale=sale.SaleDesk(sale.SaleJournal(tmp_path/'sale.db'),p['asset'],clock=lambda:int(p['sim'].timestamp))
        return a
    route='/customer/vaults/'+vk+'/holder-actions/reserve-deeds';deed=hx(p['deed'].launcher_id)
    url=route+'/'+deed;headers={'Origin':'https://test.invalid'}
    # Listing enforces the same clock as quote/consensus.
    import solslot_api.holder_reserve_sale_routes as routes
    monkeypatch.setattr(routes,'time',NS(time=lambda:float(p['sim'].timestamp)))
    test_app=app()
    async with AsyncClient(transport=ASGITransport(app=test_app),base_url='https://test.invalid') as w:
        assert (await w.get(route)).status_code==401
        w.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(bytes32.fromhex('11'*32)));assert (await w.get(url+'/quote')).status_code==403
        w.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(v.launcher_id))
        listing=await w.get(route);assert listing.status_code==200 and listing.json()['deeds'][0]['deedLauncherId']==deed,listing.text
        q=await w.get(url+'/quote');assert q.status_code==200,q.text;q=q.json()
        assert q['totalMojos']=='3030000' and q['requestedMemos']==[q['destinationPuzzleHash']]
        original=p['original'].to_bech32()
        offer=dict(offer=original,expiresAt=q['expiresAt'],quoteId=q['quoteId'])
        assert (await w.post(url+'/reviews',json=offer)).status_code==403
        assert (await w.post(url+'/reviews',headers=headers,json={**offer,'offer':p['buy'](amount=3000000).to_bech32()})).status_code==409
        reviewed=await w.post(url+'/reviews',json=offer,headers=headers);assert reviewed.status_code==200,reviewed.text
        r=reviewed.json();ident=r['operationId'];op=url+'/reviews/'+ident
        assert r['state']=='awaiting_vault_signature' and not node.pushes
        assert (await w.post(op+'/submit',json={},headers=headers)).status_code==409
        pre=(await w.get(op+'/offer')).json()
        assert pre['originalOffer']==original and not pre['matchedOffer'] and not pre['spendBundle']
        assert len(pre['unsignedCoinSpends'])==9 and r['ownerSpend'] in pre['unsignedCoinSpends']
        assert (await w.get(op.replace(vk,'0x'+'ce'*32)+'/offer')).status_code in (403,404)
        assert (await w.post(op+'/signatures',headers=headers,json={'aggregatedSignature':hx(bytes(G2Element()))})).status_code==409
        sale_native=prepare_stable_reserve_sale(**{**ctx,'expires':q['expiresAt']})
        assert pre['unsignedCoinSpends']==[sale.public_spend(s) for s in sale_native.bundle_for_wallet.coin_spends]
        owner_sig=signed([sale_native.receive_authorization],[p['key']]).aggregated_signature
        ok=await w.post(op+'/signatures',headers=headers,json={'aggregatedSignature':hx(bytes(owner_sig))})
        assert ok.status_code==200,ok.text;assert ok.json()['state']=='ready_to_submit' and not node.pushes
        portable=(await w.get(op+'/offer')).json()
        assert portable['originalOffer']==original and portable['unsignedCoinSpends'] is None
        rebuilt=Offer.from_bech32(portable['matchedOffer']).to_valid_spend()
        assert bytes(rebuilt)==bytes(SpendBundle.from_json_dict(portable['spendBundle']))
        # Submit outside Solslot using exactly the downloaded matched Chia offer.
        from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
        from chia_rs import MEMPOOL_MODE,get_flags_for_height_and_constants,validate_clvm_and_signature
        flags=MEMPOOL_MODE|get_flags_for_height_and_constants(p['sim'].block_height,DEFAULT_CONSTANTS)
        with pytest.raises(ValueError,match=r"(?i)signature|BAD_AGGREGATE_SIGNATURE"):
            validate_clvm_and_signature(rebuilt,DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM,DEFAULT_CONSTANTS,flags)
        assert (await p['cl'].push_tx(rebuilt))==(Status.SUCCESS,None)
    async with AsyncClient(transport=ASGITransport(app=app()),base_url='https://test.invalid') as w:
        w.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(v.launcher_id))
        noop=await w.post(op+'/submit',json={},headers=headers);assert noop.status_code==200 and noop.json()['submissionVerified'],noop.text
        assert not node.pushes
        await p['sim'].farm_block();settings.reserve_sales_enabled=False
        done=await w.get(op);assert done.status_code==200,done.text;r=done.json()
        assert r['state']=='confirmed' and r['spendBundleId']==hx(rebuilt.name()) and r['confirmationHeight']==p['sim'].block_height
        assert not (await node.get_coin_record_by_name_primary(r['buyerDeedCoinId']))['spent']
        assert not (await node.get_coin_record_by_name_primary(r['poolSuccessorId']))['spent']
        closed=(await w.get(route)).json()
        assert closed['state']=='unavailable' and closed['operations']==[dict(operationId=ident,deedLauncherId=deed,
            confirmationHeight=r['confirmationHeight'],state='confirmed')]
        w.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(bytes32.fromhex('11'*32)));assert (await w.get(route)).status_code==403

        again=await resolve_generation_chain(anchor,provider=node)
        assert again.economic_components[ctx['pool'].component_id].current.coin.name().hex()==r['poolSuccessorId'][2:]
        assert again.economic_components[ctx['pool'].component_id].transitions[-1].action=='STABLE_FOR_RESERVE_DEED'
        if out:=os.environ.get('RESERVE_SALE_PORTABLE_SAMPLE'):
            Path(out).write_text(json.dumps(dict(scope='Synthetic in-memory Chia simulator only',aggregateSignatureDomain=hx(domain),ownerSignature=hx(bytes(owner_sig)),quote=q,session=snap,preSignExport=pre,review=reviewed.json(),signed=ok.json(),portable=portable,confirmed=r),indent=2)+'\n')
        if out:=os.environ.get('RESERVE_SALE_HTTP_RESULT'):
            Path(out).write_text(json.dumps(dict(scope='Local Chia simulator, authenticated test HTTP with synthetic registered wallet and stable CAT',
                originalOfferSha256=portable['originalOfferSha256'], matchedOfferVerified=True,externalSubmission=True,
                networkServiceBroadcasts=len(node.pushes),bundle=r['spendBundleId'],height=r['confirmationHeight'],deed=deed,
                confirmedHolderCoin=r['buyerDeedCoinId'],poolSuccessor=r['poolSuccessorId'],price=q['principalMojos'],
                company=q['companyFeeMojos'],rewards=q['rewardsFeeMojos'],restartAndClosedRecovery=True,genesisHistoryReplayed=True,bridgeVerifiedOnChain=True,aggregateSignatureDomain=hx(domain),wrongDomainRejected=True),indent=2)+'\n')
