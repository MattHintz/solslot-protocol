"""Private authenticated HTTP against native Testnet11-domain consensus, using one original launcher."""
import importlib.util
import json
import os
from hashlib import sha256
from pathlib import Path
from secrets import token_urlsafe
from types import SimpleNamespace as NS
import pytest
from fastapi import FastAPI
from httpx import AsyncClient,ASGITransport
from chia.types.blockchain_format.program import Program
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as S
from chia.wallet.trading.offer import Offer
from chia_rs import SpendBundle,G2Element
from chia_rs.sized_bytes import bytes32

from solslot_api import credential_auth, generation_customer_portfolio_routes as portfolio,protocol_admission
from solslot_api.generation_chain_evidence import GenerationChainAnchor,resolve_generation_chain
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.holder_cash_journal import hx
from solslot_api.owner_funded_claims import ClaimChain,FundedClaims,FundedClaimJournal
from solslot_api.owner_funded_claims_routes import get_settings,router
from solslot_puzzles import load_puzzle
from tests import test_reserve_purchase_then_funded_claim_native as cycle
from tests.test_reserve_purchase_then_funded_claim_native import stamped_policy,generation
from tests.test_generation_verified_deed_transfer_native import signed
from holder_testnet_domains import testnet11_simulator_constants as native_network


def load_secondary():
    import solslot_api
    p=Path(solslot_api.__file__).resolve().parents[1]/'tests/test_secondary_paid_market_http.py'
    spec=importlib.util.spec_from_file_location('sample_node',p);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-stable-resale'],indirect=True)
@pytest.mark.parametrize('external',[True,False],ids=['independent-relay','site-recovery'])
async def test_holder_native_payout_via_http(generation,stamped_policy,tmp_path,monkeypatch,native_network,external):
    monkeypatch.setattr(cycle,'DEFAULT_CONSTANTS',native_network)
    async def relay(c,v,key,start,held,expected,maker):
        other=load_secondary()
        class N(other.SimRPC):
            async def get_pending_spends_primary(self,coin_id):
                return any(self.sim.mempool_manager.mempool.get_items_by_coin_id(bytes32.from_hexstr(coin_id)))
            async def observe_exact_protocol_bundle(self,raw):
                return {'status':'MEMPOOL'} if await self.c.get_mempool_item_by_tx_id(SpendBundle.from_json_dict(raw).name()) else None
        sim=c['sim']; node=N(sim,c['client']);node.config=NS(network='testnet11',primary_required=True)
        assert sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA==protocol_admission.AGG_SIG_ME_DATA['testnet11']
        anchor=GenerationChainAnchor(*start)
        evidence=await resolve_generation_chain(anchor,provider=node)
        pool=c['pool'];public=bytes(key.get_g1());launcher=hx(v.launcher)
        b=CustomerLaunchBindings(pool.generation,anchor.issuance.preparation_manifest_hash,pool.launcher_id,pool.config().permanent_rules.zkpassport_policy_hash,load_puzzle('vault_singleton_inner_generation_v1.clsp').get_tree_hash())
        class C(ClaimChain):
            tick=0
            def clock(self):return int(sim.timestamp)+self.tick
            def bindings(self):return b.validate()  # Fixture's private deployment pin. All matching coins are read from the actual simulator.
        runtime=NS(provider=node,index=NS(anchor=anchor,evidence=evidence))
        chain=C(runtime,pool.cash_asset); journal=tmp_path/'funded-private.sqlite'; cfg=NS(vault_session_jwt_secret=token_urlsafe(32),
            vault_session_ttl_seconds=600,generation_customer_public_origin='https://test.invalid',network='testnet11',deployment_generation_id=hx(pool.generation),
            alpha_writes_enabled=True,owner_funded_claims_enabled=False,admin_db_path=tmp_path/'admin.db')
        o=await resolve_native_identity_vault(bindings=b,launcher=v.launcher,provider=node)
        snap=dict(network='testnet11',generationId=hx(pool.generation),authType='chia_bls',owner=hx(public),ownerPublicKey=hx(public),vault=o.public())
        from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault
        snap['p2VaultPuzzleHash']=hx(puzzle_hash_for_p2_vault(v.launcher))
        assert b.vault_module==pool.permanent.vault_v2_mod_hash
        runtime.current_vault_snapshot=lambda identity:snap
        monkeypatch.setattr(portfolio,'_runtime',lambda *_:runtime)
        def record(l):return NS(launcher_id=l,auth_type=1,owner_pubkey=public,owner_evm_address=None)
        monkeypatch.setattr(credential_auth,'require_vault_record',lambda l:record(bytes32.from_hexstr(l)))
        monkeypatch.setattr(protocol_admission,'time',NS(time=chain.clock))
        def token(l):return credential_auth.issue_vault_session(cfg,credential_auth.VerifiedOwner(owner_key=hx(public),auth_type='chia_bls',vault_record=record(l)),scope='vault')[0]
        app=FastAPI();app.include_router(router);app.dependency_overrides[get_settings]=lambda:cfg
        def replace():app.state.owner_funded_claims=FundedClaims(FundedClaimJournal(journal),chain)
        replace()
        url='/customer/vaults/'+launcher+'/funded-deed-claims'
        root=url+'/'+hx(held.launcher_id)
        out=Path(os.environ.get('SOLSLOT_HOLDER_HTTP_FIXTURES',tmp_path/'artifacts'))
        if external:out.mkdir(exist_ok=True,parents=True)
        def save(name,data):
            if external:(out/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        async with AsyncClient(transport=ASGITransport(app=app),base_url='https://test.invalid',headers={'Origin':'https://test.invalid'}) as web:
            async def go(m,path,code=200,body=None):
                r=await web.request(m,path,json=body);assert r.status_code==code,(r.status_code,r.text[:2000]);return r.json()
            await go('GET',url,401)
            web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(bytes32.fromhex('30'*32)));await go('GET',url,403)
            web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,token(v.launcher));assert not (await go('GET',url))['available']
            await go('POST',root+'/review',503,{})
            cfg.owner_funded_claims_enabled=True
            # Run outside the HTTP exception redaction to make a chain-evidence failure diagnosable in this fixture.
            await chain.discover(snap)
            discovery=await go('GET',url);save('discovery',discovery)
            assert discovery['available'] and len(discovery['claims'])==1 and discovery['claims'][0]['payout_mojos']=='870000'
            await go('POST',url+'/'+hx(bytes32.fromhex('56'*32))+'/review',404,{})
            assert (await web.post(root+'/review',json={},headers={'Origin':'https://else.invalid'})).status_code==403
            await chain.material(snap,hx(held.launcher_id),chain.clock()+300)
            review=await go('POST',root+'/review',body={});save('review',review)
            assert (await go('POST',root+'/review',body={}))==review
            s=review['summary'];rid=review['review_id'];rec=root+'/receipts/'+rid;resume=root+'/resume/'+rid
            assert s['deed_coin_id']==hx(held.coin.name()) and s['vault_coin_id']==hx(v.coin.name()) and s['payout_mojos']=='870000'
            assert bytes(Offer.from_bech32(review['original_offer']))==bytes(maker)
            assert {bytes(sp) for sp in other.as_spends(review)}=={bytes(sp) for sp in expected.coin_spends}
            assert review['original_offer_text_sha256']==hx(sha256(review['original_offer'].encode('ascii')).digest())
            save('draft-export',await go('GET',rec+'/export'))
            save('session',dict(snapshot=snap,time=chain.clock(),pool_id=hx(pool.launcher_id),generation_id=hx(pool.generation),
                    policy=hx(b.bridge_policy),deed={'id':hx(held.launcher_id),'coin':hx(held.coin.name()),'puzzle_hash':hx(held.coin.puzzle_hash)}))
            tx=signed(other.as_spends(review),[key])
            reply=dict(review_id=rid,aggregate_signature=hx(bytes(tx.aggregated_signature)),original_offer=review['original_offer'])
            save('signed-response',reply)
            await go('POST',root+'/complete',409,dict(reply,aggregate_signature=hx(bytes(G2Element()))))
            await go('POST',root+'/complete',409,dict(reply,original_offer=reply['original_offer'][:-3]))
            assert (await go('GET',rec))['status']=='DRAFT' and not node.seen
            if external:
                r=await go('POST',root+'/complete',body=dict(reply,submit=False));assert r['status']=='SUBMISSION_PENDING' and not node.seen
            else:
                node.unavailable=True
                await go('POST',root+'/complete',503,reply)
                node.unavailable=False
            assert (await go('GET',rec))['status']=='SUBMISSION_PENDING'
            replace()
            if external: chain.tick=301
            else:
                # Advance the actual chain clock as well as our API clock. A stale RPC clock rightly prevents broadcasting.
                sim.pass_time(301);await sim.farm_block()
            assert chain.clock() >= review['expires_at']  # the original native funding leaf remains permanent
            cfg.owner_funded_claims_enabled=False
            hist=(await go('GET',url))['receipts'];assert hist[0]['review_id']==rid and hist[0]['status']=='SUBMISSION_PENDING'
            exported=await go('GET',rec+'/export');save('signed-export',exported)
            final=Offer.from_bech32(exported['signed_transaction_offer']).to_valid_spend()
            assert bytes(final)==bytes(tx)==bytes.fromhex(exported['spend_bundle_hex'][2:]) and hx(final.name())==exported['spend_bundle_id']
            cfg.owner_funded_claims_enabled=True
            if external:assert await c['client'].push_tx(final)==(S.SUCCESS,None)
            assert (await go('POST',resume,body={}))['status']=='SUBMITTED'
            assert len(node.seen)==(0 if external else 1)
            await sim.farm_block()
            receipt=await go('GET',rec);save('receipt',receipt)
            assert receipt['status']=='CONFIRMED' and receipt['confirmed_height']==sim.block_height
            assert (await go('POST',root+'/complete',body=reply))==receipt
            assert (await go('POST',resume,body={}))==receipt
            cfg.owner_funded_claims_enabled=False;assert (await go('GET',url))['receipts'][0]['status']=='CONFIRMED'
            assert len(node.seen)==(0 if external else 1)
            refreshed=await resolve_native_identity_vault(bindings=b,launcher=v.launcher,provider=node)
            snap['vault']=refreshed.public();assert refreshed.identity_verified
            cfg.owner_funded_claims_enabled=True
            final_status=await go('GET',url);assert not final_status['available'] and not final_status['claims'] and final_status['receipts'][0]['status']=='CONFIRMED'
            await go('POST',root+'/review',404,{})
    await cycle.exercise_holder_cycle(generation,tmp_path,relay)


def test_two_workers_get_one_unsigned_review_id(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from copy import deepcopy
    db=tmp_path/'simulated-buyer-journal.sqlite'
    j=FundedClaimJournal(db)
    sample={'generationId':'g','vaultLauncherId':'v','owner':'holder','outputs':['payout','deed','vault'],
            'data':{'summary':{'deed_id':'d','payout_mojos':'870000'},'original_offer':'same authenticated native bytes'}}
    start=Barrier(2)
    def quote(worker):
        end=301+worker
        t=deepcopy(sample)
        t['expiresAt']=end;t['data']['expires_at']=end;t['data']['summary']['expires_at']=end
        start.wait()
        return j.quote(t,1+worker)
    with ThreadPoolExecutor(2) as workers:
        a,b=workers.map(quote,range(2))
    assert a==b
    with j.db() as conn:assert conn.execute("SELECT COUNT(*) FROM holder_cash_quotes").fetchone()[0]==1
