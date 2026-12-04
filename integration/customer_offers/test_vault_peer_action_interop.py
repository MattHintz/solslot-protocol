"""One confirmed SmartDeed sale, a two-owner gift back, and real payments between the same two vaults."""
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import calculate_synthetic_secret_key, DEFAULT_HIDDEN_PUZZLE_HASH
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol, lineage_proof_for_coinsol
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint32, uint64
from hashlib import sha256
import pytest

from solslot_api.generation_customer_vault import resolve_native_identity_vault
from solslot_api.secondary_chain import SaleBindings, sale_inner
from solslot_api.generation_customer_launch import CustomerLaunchBindings
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_vault_identity import build_generation_identity_bundle
from solslot_puzzles.holder_resale import Terms, prepare, seller_review
from solslot_puzzles.testing.holder_resale_fixture import verified_sale_fixture, signed, b32
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_token_transfers import token_receive_inner, token_input_from_parent, build_vault_token_send
from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
from tests.test_vault_token_transfers_native import ACS, origins, fund, write_receipt

OK = (MempoolInclusionStatus.SUCCESS, None)


def gift_parts_for_probe(sender, recipient, deed, when):
    """Independently encode exactly the m/t ABI. It deliberately delegates rejection to the real programs."""
    module = sender.inner.uncurry()[0].get_tree_hash()
    dest = list(recipient.inner.uncurry()[1].as_iter())
    target = puzzle_for_p2_vault(recipient.launcher_id)
    def op(v, tag, params):
        return v.spend(Program.to([v.coin.name(),v.inner.get_tree_hash(),1,tag,params]))
    return [
        op(sender,b'm',[deed.launcher_id,deed.coin.name(),when,b'',module,
           [*dest[:5],recipient.inner.get_tree_hash(),recipient.coin.name()]]),
        op(recipient,b't',[sender.coin.puzzle_hash,sender.coin.name(),deed.launcher_id,deed.coin.name(),when,b'']),
        deed.spend(Program.to([sender.inner.get_tree_hash(),sender.coin.name(),deed.launcher_id,
            deed.inner.get_tree_hash(),1,target.get_tree_hash(),deed.coin.name()]))
    ], target


async def add_verified_original(sim, client, pool):
    """Make a genuinely, independently stamped original recipient on the exact same pool and ZK bridge."""
    owner = AugSchemeMPL.key_gen(bytes([98])*32)
    vk = tuple(AugSchemeMPL.key_gen(bytes([i])*32) for i in (111,112,113))
    pubs = tuple(bytes(k.get_g1()) for k in vk)
    origin = (await origins(client))[-1]
    launcher = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
    pub=bytes(owner.get_g1()); merkle=Program.to(pub).get_tree_hash()
    opts=dict(vault_launcher_id=launcher, owner_pubkey=pub, auth_type=1,
              members_merkle_root=merkle, pool_launcher_id=pool, zkpassport_bridge_policy_hash=make_bridge_policy_hash(pubs,2))
    inner=vault_inner(**opts)
    conds,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    source=make_spend(origin,ACS,Program.to([*conds,[51,ACS.get_tree_hash(),int(origin.amount)-1]]))
    assert await client.push_tx(SpendBundle([source,launch],G2Element()))==OK
    await sim.farm_block(); tip=SingletonTip(launcher,inner,compute_additions(launch)[0],launch).validate()
    origin=(await origins(client))[-1]; bridge=Coin(origin.name(),opts['zkpassport_bridge_policy_hash'],uint64(1))
    pay=make_spend(origin,ACS,Program.to([[51,bridge.puzzle_hash,1],[51,ACS.get_tree_hash(),int(origin.amount)-1]]))
    assert await client.push_tx(SpendBundle([pay],G2Element()))==OK
    await sim.farm_block(); now=int(sim.timestamp); root=b32(29)
    stamped=build_generation_identity_bundle(bridge_parent_id=origin.name(), bridge_amount=1,validator_pubkeys=pubs,
        threshold=2,signer_indices=(0,1),vault_coin=tip.coin,vault_launcher_id=launcher,owner_pubkey_bytes=pub,
        auth_type=1,members_merkle_root=merkle,pool_launcher_id=pool,new_identity_attest_root=root,
        attestation_leaf_hash=root,scoped_nullifier=b32(79),nullifier_type=1,service_scope_hash=b32(81),
        service_subscope_hash=b32(82),proof_timestamp=now,current_timestamp=now,
        lineage_proof=lineage_proof_for_coinsol(launch),signature_data=b'')
    assert stamped.bridge.coin_spend.coin==bridge
    assert await client.push_tx(signed(stamped.spend_bundle.coin_spends,[owner,*vk]))==OK
    await sim.farm_block()
    return tip.advanced(stamped.vault_spend,vault_inner(**opts,identity_attest_root=root)),owner


class ProofRPC:
    """Only adapt query names and JSON, reading actual SpendSim records and spends."""
    def __init__(self, client): self.client = client
    async def get_network_info_primary(self): return {"network_name":"testnet11"}
    async def get_coin_record_by_name_primary(self, coin_id):
        r=await self.client.get_coin_record_by_name(bytes32.from_hexstr(coin_id))
        return dict(r.to_json_dict(), spent=bool(r.spent_block_index)) if r else None
    async def get_puzzle_and_solution_primary(self, coin_id, height):
        s=await self.client.get_puzzle_and_solution(bytes32.from_hexstr(coin_id),uint32(height))
        return s.to_json_dict() if s else None


@pytest.mark.asyncio
async def test_same_verified_vaults_can_trade_gift_back_and_spend_sale_proceeds_and_ordinary_cat():
    async with verified_sale_fixture() as (sim,client,(a,b),deed,keys,funding):
        av, bv = a.launcher_id, b.launcher_id
        native_a, native_b = [token_receive_inner(v).get_tree_hash() for v in (a,b)]
        deed_a,deed_b=[puzzle_for_p2_vault(v).get_tree_hash() for v in (av,bv)]
        assert len({native_a,native_b,deed_a,deed_b,av,bv})==6
        params=list(a.inner.uncurry()[1].as_iter())
        original,original_key=await add_verified_original(sim,client,params[7].as_atom())
        assert list(original.inner.uncurry()[1].as_iter())[5:]==params[5:]
        provider=ProofRPC(client)
        def bindings(cls,tip): return cls(b32(1),b32(2),bytes32(params[7].as_atom()),
            bytes32(params[5].as_atom()),tip.inner.uncurry()[0].get_tree_hash())
        original_seen=await resolve_native_identity_vault(bindings=bindings(CustomerLaunchBindings,original),
            launcher=original.launcher_id,provider=provider)
        assert original_seen.identity_verified and original_seen.coin==original.coin
        incompatible,_=gift_parts_for_probe(a,original,deed,int(sim.timestamp))
        with pytest.raises(ValueError):
            signed(incompatible,[*keys,original_key])
        assert (await client.push_tx(SpendBundle(incompatible,G2Element())))[0]!=OK[0]

        now=int(sim.timestamp)
        terms=Terms(native_a,75_000,now+3600,b32(90))
        sale=prepare(seller=a,buyer=b,deed=deed,terms=terms,now=now,timestamp=now,
                     funding_coin=funding,funding_public_key=keys[1].get_g1(),fee=37)
        maker=signed([seller_review(a,deed,terms)],[keys[0]])
        buyer_keys=[keys[1],calculate_synthetic_secret_key(keys[1],DEFAULT_HIDDEN_PUZZLE_HASH)]
        take_sig=signed([sale.receiver_spend,sale.payment_spend],buyer_keys).aggregated_signature
        original_offer=bytes(sale.buyer_offer(take_sig))
        ordinary_sale=sale.settle(maker.aggregated_signature,original_offer,take_sig)
        assert await client.push_tx(ordinary_sale)==OK
        await sim.farm_block()
        assert sale.output.launcher_id==deed.launcher_id and sale.output.inner.get_tree_hash()==deed_b
        async def block(coin):
            item=await client.get_coin_record_by_name(coin.name())
            assert item and item.coin==coin
            return int(item.confirmed_block_index)
        sold_block=await block(sale.output.coin)
        proceeds=next(c for c in ordinary_sale.additions() if c.puzzle_hash==native_a and c.amount==75_000)
        assert await block(proceeds)==sold_block
        pay_parent=next(s for s in ordinary_sale.coin_spends if s.coin.name()==proceeds.parent_coin_info)
        a=a.advanced(sale.seller_spend,a.inner); b=sale.receiver_tip
        parts,target=gift_parts_for_probe(b,a,sale.output,int(sim.timestamp))
        # Recipient cannot accept alone; sender cannot issue a unilateral gift.
        for partial in ([parts[0],parts[2]], [parts[1],parts[2]]):
            assert (await client.push_tx(signed(partial,keys)))[0]!=OK[0]
        gift=signed(parts,keys)
        assert await client.push_tx(gift)==OK
        await sim.farm_block()
        gifted=sale.output.advanced(parts[2],target); a=a.advanced(parts[1],a.inner); b=b.advanced(parts[0],b.inner)
        assert gifted.launcher_id==deed.launcher_id and gifted.inner.get_tree_hash()==deed_a
        gifted_block=await block(gifted.coin)
        assert gifted_block>sold_block and (await client.get_coin_record_by_name(sale.output.coin.name())).spent
        assert not (await client.get_coin_record_by_name(gifted.coin.name())).spent
        assert (await client.push_tx(gift))[0]!=OK[0]
        assert (token_receive_inner(a).get_tree_hash(),token_receive_inner(b).get_tree_hash())==(native_a,native_b)

        # Spend the actual output of the prior sale from the seller's receiving address.
        paid = build_vault_token_send(vault=a,inputs=[token_input_from_parent(proceeds,None,pay_parent)],
            asset_id=None,destination_inner_hash=native_b,amount=50_000,fee_mojos=9,timestamp=int(sim.timestamp))
        assert paid.asset_change==24_991
        xch=signed(paid.spend_bundle.coin_spends,[keys[0]])
        assert await client.push_tx(xch)==OK
        await sim.farm_block()
        payment_block=await block(paid.recipient_coin); assert await block(paid.asset_change_coin)==payment_block
        a=paid.successor
        # Also send a real standard CAT in the other direction.
        inputs=await fund(sim,client,b,[1401,702],asset=True)
        asset=inputs[0].asset_id
        cat=build_vault_token_send(vault=b,inputs=inputs,asset_id=asset,destination_inner_hash=native_a,
            amount=1600,fee_mojos=0,timestamp=int(sim.timestamp))
        assert cat.asset_change==503
        cat_signed=signed(cat.spend_bundle.coin_spends,[keys[1]])
        assert await client.push_tx(cat_signed)==OK
        await sim.farm_block()
        cat_block=await block(cat.recipient_coin); assert await block(cat.asset_change_coin)==cat_block
        assert (await client.get_coin_record_by_name(gifted.coin.name())).spent is False
        b=cat.successor
        identity_proofs=[]
        for tip in (a,b):
            proof=await resolve_native_identity_vault(bindings=bindings(SaleBindings,tip),launcher=tip.launcher_id,
                provider=provider,inner_factory=sale_inner)
            assert proof.coin==tip.coin and proof.inner==tip.inner and proof.identity_verified
            identity_proofs.append({'launcher':tip.launcher_id.hex(),'currentCoinId':tip.coin.name().hex(),
                'stampHeight':proof.stamp_height,'confirmedHeight':proof.confirmed_height})
        write_receipt('peer-actions',{'environment':'private Chia SpendSim, Testnet11 BLS domain, synthetic authorized identities',
            'identity':'Both paid-sale vaults received the two-validator stamp through the genuine bridge.',
            'moduleHash':a.inner.uncurry()[0].get_tree_hash().hex(),'otherVerifiedModuleHash':original.inner.uncurry()[0].get_tree_hash().hex(),
            'vaultA':av.hex(),'vaultB':bv.hex(),'deedLauncher':deed.launcher_id.hex(),'initialHolder':av.hex(),
            'sale':{'bundleId':ordinary_sale.name().hex(),'orderOfferSha256':sha256(original_offer).hexdigest(),
                'newHolder':bv.hex(),'deedCoin':sale.output.coin.name().hex(),'settlementHeight':sold_block,
                'sellerProceedsCoin':proceeds.name().hex(),'amountMojos':75000,'feeMojos':37},
            'giftBack':{'bundleId':gift.name().hex(),'previousCoin':sale.output.coin.name().hex(),
                'deedCoin':gifted.coin.name().hex(),'newHolder':av.hex(),'settlementHeight':gifted_block,
                'missingPartyRejected':True,'replayRejected':True,'crossGenerationVerifiedReceiverRejected':True},
            'proceedsPayment':{'bundleId':xch.name().hex(),'amountMojos':50000,'feeMojos':9,
                'changeMojos':24991,'payer':av.hex(),'receiver':bv.hex(),'recipientCoin':paid.recipient_coin.name().hex(),'settlementHeight':payment_block},
            'catPayment':{'bundleId':cat_signed.name().hex(),'assetId':asset.hex(),'payer':bv.hex(),'receiver':av.hex(),
                'amountInAtomicUnits':1600,'changeInAtomicUnits':503,'recipientCoin':cat.recipient_coin.name().hex(),'settlementHeight':cat_block},
            'currentIdentityProofAfterAllActions':identity_proofs,
            'legacyVaultMigrated':False,'liveNetwork':False})
