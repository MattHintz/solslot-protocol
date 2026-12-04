"""Fund a project on a private Chia chain and collect through the real customer HTTP handlers."""
import json
import os
from hashlib import sha256
from pathlib import Path
from secrets import token_urlsafe
from types import SimpleNamespace as NS

import pytest
from holder_testnet_domains import testnet11_simulator_constants as native_network
from chia_rs.sized_bytes import bytes32
from chia.wallet.trading.offer import Offer
from chia_rs import SpendBundle,G2Element
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from solslot_api import credential_auth, generation_customer_portfolio_routes as portfolio, protocol_admission
from solslot_api.config import get_settings
from solslot_api.generation_chain_evidence import SingletonHistory
from solslot_api.holder_cash_journal import hx
from solslot_api.holder_reserve_collect import CollectJournal
from solslot_api.holder_reserve_collect_routes import router
from solslot_api.vault_chain_evidence import read_vault_coin
from tests.test_cash_generation_lineage_private import prepare_mixed_reserve, generation
from tests.test_generation_transactions_native import tip
from test_holder_cash_http import Node


@pytest.mark.asyncio
@pytest.mark.parametrize("generation",["batch-cash"],indirect=True)
@pytest.mark.parametrize("external",[False,True],ids=["site-relay","independent-node"])
async def test_permissionless_reserve_collection_through_customer_route(generation,tmp_path,monkeypatch,external):
    p=await prepare_mixed_reserve(generation)
    class MovingNode(Node):
        advance=False
        advance_at_fee=False
        quoted_fee=0
        pending=False
        header_reads=0
        async def get_puzzle_and_solution_primary(self,*args):
            if self.advance:
                self.advance=False
                await self.sim.farm_block()
            return await super().get_puzzle_and_solution_primary(*args)
        async def get_block_record_primary(self,digest):
            self.header_reads+=1
            block=await self.node.get_block_record(bytes32.from_hexstr(digest))
            # SpendSim has only transaction blocks. Its header commits to the previous transaction block.
            assert block.is_transaction_block and int(block.prev_transaction_block_height)==int(block.height)-1
            return {"success":True,"block_record":{"header_hash":hx(block.header_hash),"height":int(block.height),
                "prev_hash":hx(block.prev_transaction_block_hash)}}
        async def get_pending_spends_primary(self,digest):
            return self.pending or any(self.sim.mempool_manager.mempool.get_items_by_coin_id(bytes32.from_hexstr(digest)))
        async def get_fee_estimate(self,**args):
            assert args['require_primary'] and args['target_times']==[300]
            if self.advance_at_fee:
                self.advance_at_fee=False
                await self.sim.farm_block()
            return {"full_node_synced":True,"peak_height":int(self.sim.block_height),
                "last_peak_timestamp":int(self.sim.timestamp),"node_time_utc":int(self.sim.timestamp),
                "mempool_size":0,"mempool_max_size":10000000000,"target_times":[300],"estimates":[self.quoted_fee]}
    node=MovingNode(p)
    monkeypatch.setattr(protocol_admission,"time",NS(time=lambda:float(node.sim.timestamp)))
    vault=bytes32.fromhex("78"*32); public=bytes(p["holder"]["key"].get_g1());owner=hx(public)
    vk=hx(vault);g=hx(p["pool"].generation);root=f"/customer/vaults/{vk}/holder-actions/reserve-payouts"
    settings=NS(network="testnet11",deployment_generation_id=g,reserve_payouts_enabled=True,holder_cash_asset_id=hx(p["asset"]),
        alpha_writes_enabled=True,launch_control_enabled=False,generation_customer_public_origin="https://test.invalid",
        vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,admin_db_path=tmp_path/"admin")
    snap={"network":"testnet11","generationId":g,"vault":{"vaultLauncherId":vk},"owner":owner,"authType":"chia_bls"}
    async def history(state,singleton,events=()):
        rec=read_vault_coin(await node.get_coin_record_by_name_primary(hx(singleton.coin.name())),singleton.coin.name())
        return SingletonHistory(state,rec,(rec,),events,singleton.parent)
    pool=await history(p["cr"].after,p["claimed"].next_pool,(p["cr"],))
    st=await history(generation["parameters"],tip(generation["parameters_coin"]))
    mint=await history(generation["mint"],tip(generation["mint_coin"]))
    gov=await history(generation["gov"],tip(generation["gov_coin"]))
    registry=await history(generation["registry"],tip(generation["registry_coin"]))
    e=NS(registry=registry,governance=gov,economic_components={h.state.component_id:h for h in (pool,st,mint)},
         current_records=tuple(x.current for x in (pool,st,mint,gov,registry)),tickets=())
    runtime=NS(index=NS(evidence=e,anchor=NS(governance=p["initial_governance"],issuance=NS(bindings=lambda:generation["bindings"]))),
               provider=node,current_vault_snapshot=lambda _:snap)
    monkeypatch.setattr(portfolio,"_runtime",lambda *_:runtime)
    assert node.sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA==protocol_admission.AGG_SIG_ME_DATA["testnet11"]
    def record(key):return NS(launcher_id=key,auth_type=1,owner_pubkey=public,owner_evm_address=None)
    monkeypatch.setattr(credential_auth,"require_vault_record",lambda key:record(bytes32.from_hexstr(key)))
    cookie=credential_auth.issue_vault_session(settings,credential_auth.VerifiedOwner(owner_key=owner,auth_type="chia_bls",vault_record=record(vault)),scope="vault")[0]
    def app():
        a=FastAPI();a.include_router(router);a.dependency_overrides[get_settings]=lambda:settings;return a
    headers={"Origin":"https://test.invalid"}
    async with AsyncClient(transport=ASGITransport(app=app()),base_url="https://test.invalid") as web:
        assert (await web.get(root)).status_code==401
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie)
        node.advance=True
        resp=await web.get(root);assert resp.status_code==200,resp.text
        assert node.header_reads>=1
        info=resp.json();assert info["state"]=="available" and info["operations"]==[],info
        c,=info["claims"]; assert (c["grossMojos"],c["protectedMojos"],c["rewardsMojos"],c["companyMojos"])==("870000","861300","2610","6090")
        url=root+"/"+c["deedLauncherId"]+"/reviews"
        assert (await web.post(url,json={})).status_code==403
        assert (await web.post(url,json={"recipient":vk},headers=headers)).status_code==422
        node.quoted_fee=100
        assert (await web.post(url,json={},headers=headers)).status_code==503
        node.quoted_fee=0;node.pending=True
        assert (await web.post(url,json={},headers=headers)).status_code==503
        node.pending=False;node.advance_at_fee=True
        prior_hash_reads=node.header_reads
        reviewed=await web.post(url,json={},headers=headers);assert reviewed.status_code==200,reviewed.text
        assert node.header_reads>prior_hash_reads
        rr=reviewed.json();op=url+"/"+rr["operationId"]
        assert rr["state"]=="prepared" and (await web.get(op)).json()["state"]=="prepared" and not node.pushes
        exported=await web.get(op+"/portable");assert exported.status_code==200 and "no-store" in exported.headers["cache-control"]
        portable=exported.json()
        assert portable["schema"]=="solslot.reserve-collection-export.v1" and portable["operationId"]==rr["operationId"] and not node.pushes
        b=SpendBundle.from_json_dict(portable["spendBundle"])
        assert hx(b.name())==portable["spendBundleId"]==rr["spendBundleId"] and portable["protectedCoinId"]==rr["claim"]["protectedCoinId"]
        assert (await web.get(op.replace(vk,"0x"+"ef"*32)+"/portable")).status_code in (403,404)
        assert portable["matchedOfferSha256"]==sha256(portable["matchedOffer"].encode("ascii")).hexdigest()
        assert portable["originalFundingOfferSha256"]==sha256(portable["originalFundingOffer"].encode("ascii")).hexdigest()
        original=Offer.from_bech32(portable["originalFundingOffer"])
        assert set(original.requested_payments)=={bytes32.from_hexstr(c["deedLauncherId"])}
        [funding_spend]=original.coin_spends()
        assert hx(funding_spend.coin.name())==c["fundingCoinId"]
        full=Offer.from_bech32(portable["matchedOffer"]);peer=full.to_valid_spend()
        assert full.is_valid() and funding_spend in full.coin_spends()
        assert bytes(peer)==bytes(b) and peer.aggregated_signature==G2Element()
        if external:
            # Loss of optional file data cannot turn a genuine but unrelated maker into this review's Offer.
            journal=CollectJournal(tmp_path/"admin.reserve-collect.sqlite3")
            raw={key:value for key,value in portable.items() if key not in
                 ("matchedOffer","matchedOfferSha256","originalFundingOffer","originalFundingOfferSha256")}
            other_funding=p["claimed"].funding_offer.to_bech32()
            assert other_funding!=portable["originalFundingOffer"]
            def set_files(maker_text,maker_digest,match_digest):
                with journal.db() as db:
                    db.execute("UPDATE funded_reserve_offers SET funding_offer=?, funding_sha256=?, matched_sha256=? WHERE vault=? AND generation=? AND deed=? AND id=?",
                               (maker_text,maker_digest,match_digest,vk,g,c["deedLauncherId"],rr["operationId"]))
            for maker_text,maker_digest,match_digest in (
                    (portable["originalFundingOffer"],portable["originalFundingOfferSha256"],"0"*64),
                    (other_funding,sha256(other_funding.encode("ascii")).hexdigest(),portable["matchedOfferSha256"]),
                    ("unreadable\u2014Offer","0"*64,portable["matchedOfferSha256"])):
                set_files(maker_text,maker_digest,match_digest)
                fallback=await web.get(op+"/portable")
                assert fallback.status_code==200 and fallback.json()==raw and not node.pushes
            set_files(portable["originalFundingOffer"],portable["originalFundingOfferSha256"],portable["matchedOfferSha256"])
            assert (await web.get(op+"/portable")).json()==portable
            if dest:=os.environ.get("COLLECT_PORTABLE_FIXTURE"):Path(dest).write_text(json.dumps(portable)+"\n")
            assert await p["cl"].push_tx(peer)==(MempoolInclusionStatus.SUCCESS,None) and not node.pushes
        else:
            sent=await web.post(op+"/submit",json={},headers=headers);assert sent.status_code==200,sent.text
            assert sent.json()["state"]=="submitted" and not sent.json()["submissionVerified"] and len(node.pushes)==1
    async with AsyncClient(transport=ASGITransport(app=app()),base_url="https://test.invalid") as web:
        web.cookies.set(credential_auth.VAULT_SESSION_COOKIE,cookie)
        if not external:
            replay=await web.post(op+"/submit",json={},headers=headers);assert replay.status_code==200,replay.text
            assert replay.json()["submissionVerified"] and len(node.pushes)==1
        else:assert not node.pushes
        await p["sim"].farm_block();settings.reserve_payouts_enabled=False
        closed=await web.post(op+"/submit",json={},headers=headers);assert closed.status_code==503,closed.text
        result=await web.get(op);assert result.status_code==200,result.text
        out=result.json();assert out["state"]=="confirmed"
        assert (await web.get(root)).json()["operations"][0]["state"]=="confirmed"
        changes=[]
        for key,expected in [("protectedCoinId",861300),("rewardsCoinId",2610),("companyCoinId",6090)]:
            r=await node.get_coin_record_by_name_primary(out["claim"][key]); assert not r["spent"] and r["coin"]["amount"]==expected
            changes.append((key,out["claim"][key],expected))
        assert not await p["unspent"](p["othercoin"])
        assert (await web.get(op+"/portable")).json()==portable
        if where:=os.environ.get("INDEPENDENT_COLLECT_RECEIPT" if external else "HOLDER_COLLECT_RECEIPT"):
            Path(where).write_text(json.dumps(dict(environment="Private native Chia simulator, two actual test deeds, synthetic project, authenticated test session",
                heldDeed=c["deedLauncherId"],retired=True,originalFunding=c["fundingCoinId"],settlementAsset=c["assetId"],
                amountsAndCoins=changes,bundle=out["spendBundleId"],height=out["confirmationHeight"],broadcasts=len(node.pushes),
                walletSignaturesRequested=0,feeMojos=0,receiptRecoveredAfterClosure=True,
                submittedFromNativeOffer=external,exactMatchedOfferSha256=portable["matchedOfferSha256"],
                fundingOfferSha256=portable["originalFundingOfferSha256"]),indent=2)+"\n")
