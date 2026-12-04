"""Synthetic admitted deployment and browser session. All balances, vaults, deed lineage, settlement and recovery use the real reduced node."""
import json,os,importlib.util
from pathlib import Path
from types import SimpleNamespace as NS
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk,calculate_synthetic_secret_key,DEFAULT_HIDDEN_PUZZLE_HASH
from chia.wallet.trading.offer import Offer
from chia_rs import SpendBundle,G2Element
from fastapi import FastAPI, Request,HTTPException
from httpx import ASGITransport,AsyncClient
from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_api.generation_chain_evidence import SingletonHistory
from solslot_api.vault_chain_evidence import read_vault_coin
from solslot_api.secondary_journal import h
from solslot_api.holder_cash_journal import CashJournal
from solslot_api.reserve_exchange import Exchange
from solslot_api.reserve_exchange_chain import ReverseChain
from solslot_api.reserve_exchange_routes import router,_owner_context,get_settings
from solslot_puzzles import load_puzzle
from tests.test_generation_verified_deed_transfer_native import signed,tip
from tests.test_generation_registry_native import b32
from tests.test_generation_governance_native import push
from chia.types.coin_spend import make_spend
from chia.types.blockchain_format.program import Program
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
import solslot_api
api_tests=Path(solslot_api.__file__).resolve().parents[1]/"tests"
spec=importlib.util.spec_from_file_location('secondary_fixture',api_tests/"test_secondary_paid_market_http.py");other=importlib.util.module_from_spec(spec);spec.loader.exec_module(other)


async def exercise(*,anchor,c,k,pool,acquired,inv,edition,v,public,key,selected,exact,deed,monkeypatch,tmp_path):
    sim=c['sim'];node=other.SimRPC(sim,c['client']);node.config=NS(network='testnet11',primary_required=True)
    # Follow every pool, statutes, registry, mint and governance child from genesis on the node.
    from solslot_api.generation_chain_evidence import GenerationChainAnchor, resolve_generation_chain
    e=await resolve_generation_chain(anchor,provider=node)
    p=e.economic_components[pool.component_id]
    assert p.current.coin==acquired.successors[0].coin and e.governance.current.coin==acquired.funding_tip.coin
    b=CustomerLaunchBindings(pool.generation,anchor.issuance.preparation_manifest_hash,pool.launcher_id,pool.config().permanent_rules.zkpassport_policy_hash,load_puzzle('vault_singleton_inner_generation_v1.clsp').get_tree_hash())
    class C(ReverseChain):
        def clock(self):return int(sim.timestamp)
        def bindings(self):return b.validate()
    runtime=NS(provider=node,index=NS(evidence=e))
    chain=C(runtime);owner=await resolve_native_identity_vault(bindings=b,launcher=v.launcher,provider=node)
    snap=dict(network='testnet11',authType='chia_bls',ownerPublicKey=h(public),owner=h(public),generationId=h(pool.generation),vault=owner.public())
    from secrets import token_urlsafe
    from solslot_api import credential_auth, generation_customer_portfolio_routes as portfolio
    from chia_rs.sized_bytes import bytes32
    cfg=NS(vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,generation_customer_public_origin='https://solslot.com',network='testnet11',deployment_generation_id=h(pool.generation),alpha_writes_enabled=True,reserve_deed_exchange_enabled=True,
           launch_control_enabled=False,admin_db_path=str(tmp_path/'admin.db'))
    a=FastAPI();a.include_router(router);path=tmp_path/'reverse.db'
    a.state.reserve_exchange=Exchange(CashJournal(path),chain)
    monkeypatch.setattr('solslot_api.protocol_admission.time',NS(time=chain.clock))
    runtime.current_vault_snapshot=lambda launcher:snap
    monkeypatch.setattr(portfolio,'_runtime',lambda *_:runtime)
    def record(launcher):return NS(launcher_id=launcher,auth_type=1,owner_pubkey=public,owner_evm_address=None)
    monkeypatch.setattr(credential_auth,'require_vault_record',lambda launcher:record(bytes32.from_hexstr(launcher)))
    def cookie(launcher):return credential_auth.issue_vault_session(cfg,credential_auth.VerifiedOwner(owner_key=h(public),auth_type='chia_bls',
        vault_record=record(launcher)),scope='vault')[0]
    a.dependency_overrides[get_settings]=lambda:cfg
    acs=Program.to(1);origin=(await c['client'].get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False))[0].coin
    wallet=puzzle_for_pk(key.get_g1());await push(c,[make_spend(origin,acs,Program.to([[51,wallet.get_tree_hash(),5000],[51,acs.get_tree_hash(),origin.amount-5000]]))])
    url='/customer/vaults/'+h(v.launcher)+'/reserve-exchange';deed_url=url+'/'+h(deed.launcher_id)
    external=os.environ.get('REVERSE_EXTERNAL_RELAY','1')=='1';pathout=Path(os.environ.get('SOLSLOT_REVERSE_OFFER_FILES',tmp_path/'reverse'));pathout.mkdir(parents=True,exist_ok=True)
    def save(name,val): (pathout/(name+'.json')).write_text(json.dumps(val,indent=2)+'\n')
    async with AsyncClient(transport=ASGITransport(app=a),base_url='https://solslot.com',headers={'Origin':'https://solslot.com'}) as api:
        assert (await api.get(url)).status_code==401
        api.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(bytes32.fromhex('11'*32)));assert (await api.get(url)).status_code==403
        api.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie(v.launcher))
        async def go(method,path,status=200,data=None):
            rs=await api.request(method,path,json=data);assert rs.status_code==status,(rs.status_code,rs.text[:1500]);return rs.json()
        status=await go('GET',url);assert status['available'] and len(status['inventory'])==2;save('inventory',status)
        cfg.reserve_deed_exchange_enabled=False;assert not (await go('GET',url))['available']
        await go('POST',deed_url+'/review',503,{});cfg.reserve_deed_exchange_enabled=True
        review=await go('POST',deed_url+'/review',data={'network_fee_mojos':'37'});save('review',review)
        summary=review['summary'];assert summary['fee_change_mojos']=='4963' and summary['change_sols_mojos']!='0'
        orig=Offer.from_bech32(review['original_offer'])
        assert orig._bundle.aggregated_signature==G2Element() and len(orig.coin_spends())==1
        ss=other.as_spends(review);native=signed(ss,[key,calculate_synthetic_secret_key(key,DEFAULT_HIDDEN_PUZZLE_HASH)])
        body=dict(review_id=review['review_id'],aggregate_signature=h(bytes(native.aggregated_signature)),original_offer=review['original_offer'])
        save('signed-response',body)
        save('session',dict(snapshot=snap,sols_input=dict(id=summary['sols_input_coin_id'],amount=str(selected.amount),puzzle_hash=h(selected.puzzle_hash)),
            deed={'id':h(deed.launcher_id),'coin':h(deed.coin.name()),'puzzle_hash':h(deed.coin.puzzle_hash)},pool_id=h(pool.launcher_id),
            pool_coin_id=h(p.current.coin.name()),policy=h(b.bridge_policy),time=chain.clock()))
        recurl=deed_url+'/receipts/'+review['review_id']
        assert (await go('GET',recurl))['status']=='DRAFT'
        await go('POST',deed_url+'/complete',409,{**body,'original_offer':body['original_offer'][:-2]+'00'})
        await go('POST',deed_url+'/complete',409,{**body,'aggregate_signature':h(bytes(G2Element()))})
        node.unavailable=True;await go('POST',deed_url+'/complete',503,body)
        assert (await go('GET',recurl))['status']=='SUBMISSION_PENDING' and not node.seen
        over=await go('GET',recurl+'/export');assert over['original_offer']==review['original_offer'] and over['spend_bundle_id']==h(native.name())
        save('signed-export',over); assert bytes.fromhex(over['spend_bundle_hex'][2:])==bytes(native)
        assert bytes(Offer.from_bech32(over['signed_transaction_offer']).to_valid_spend())==bytes(native)
        assert SpendBundle.from_bytes(bytes.fromhex(over['spend_bundle_hex'][2:])).name()==native.name()
        cfg.reserve_deed_exchange_enabled=False;assert (await go('GET',recurl+'/export'))==over;cfg.reserve_deed_exchange_enabled=True
        a.state.reserve_exchange=Exchange(CashJournal(path),chain);node.unavailable=False
        if external:
            # Use the ordinary Chia Offer reader and an independent submission, without the checkout server.
            from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
            relay=Offer.from_bech32(over['signed_transaction_offer']).to_valid_spend()
            assert await c['client'].push_tx(relay)==(Status.SUCCESS,None)
            async def external_observe(raw):
                tx=WalletSpendBundle.from_json_dict(raw)
                return {'status':'MEMPOOL'} if await c['client'].get_mempool_item_by_tx_id(tx.name()) else None
            node.observe_exact_protocol_bundle=external_observe
        res=await go('POST',deed_url+'/resume/'+review['review_id'],data={});assert res['status']=='SUBMITTED' and res['transaction_id']==h(native.name())
        await sim.farm_block();res=await go('GET',recurl);save('receipt',res)
        assert res['status']=='CONFIRMED' and res['confirmed_height']==sim.block_height
        assert (await go('POST',deed_url+'/complete',data=body))==res and len(node.seen)==(0 if external else 1)
        again=await resolve_generation_chain(anchor,provider=node)
        proven=again.economic_components[pool.component_id].transitions[-1]
        assert proven.action=='SOLS_TO_DEED' and all(r.deed_launcher_id!=deed.launcher_id for r in proven.inventory)
        save('replay',{'scope':'local Chia simulator','confirmed_from_genesis':True,'independent_external_relay':external,'checkout_broadcast_count':len(node.seen),'action':proven.action,
            'pool_successor_id':h(proven.successor.name()),'remaining_reserve_deed_count':len(proven.inventory),'exact_original_delivered':h(proven.inventory[0].deed_launcher_id)!=h(deed.launcher_id)})
        return native
