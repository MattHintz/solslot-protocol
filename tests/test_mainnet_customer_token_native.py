"""Native Mainnet domain tests use synthetic keys and SpendSim only."""
from pathlib import Path
from dataclasses import replace
import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles import load_puzzle, PUZZLE_FILENAMES
from solslot_puzzles.generation_vault import vault_inner, vault_module
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.vault_token_transfers import token_receive_inner, token_input_from_parent, token_output_hash, build_vault_token_send, MAINNET_MODULE_HASH, MODULE_HASH

OK=(MempoolInclusionStatus.SUCCESS,None)
ACS=Program.to(1)
TESTNET=bytes32.fromhex('37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615')


def sign(bundle,key,domain):
    signatures=[]
    for spend in bundle.coin_spends:
        conditions=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,11_000_000_000)
        for public,message in pkm_pairs_for_conditions_dict(conditions,spend.coin,domain):
            assert public == key.get_g1()
            signatures.append(AugSchemeMPL.sign(key,message))
    return SpendBundle(bundle.coin_spends,AugSchemeMPL.aggregate(signatures))


async def launch(sim,client,key,network):
    origins=[r.coin for r in await client.get_coin_records_by_puzzle_hash(ACS.get_tree_hash(),include_spent_coins=False) if r.coin.amount>10000]
    coin=origins[-1];launcher=Coin(coin.name(),SINGLETON_LAUNCHER_HASH,uint64(1)).name();pk=bytes(key.get_g1())
    inner=vault_inner(network=network,vault_launcher_id=launcher,owner_pubkey=pk,auth_type=1,
        members_merkle_root=Program.to(pk).get_tree_hash(),pool_launcher_id=bytes32(b'P'*32))
    conditions,origin=launch_conditions_and_coinsol(coin,inner,[],uint64(1))
    spend=make_spend(coin,ACS,Program.to([*conditions,[51,ACS.get_tree_hash(),int(coin.amount)-1]]))
    assert await client.push_tx(SpendBundle([spend,origin],G2Element()))==OK
    await sim.farm_block()
    return SingletonTip(launcher,inner,compute_additions(origin)[0],origin).validate()


@pytest.mark.asyncio
async def test_mainnet_receiver_full_send_and_network_replay_rejection():
    async with SpendSim.managed(None,defaults=DEFAULT_CONSTANTS) as sim:
        client=SimClient(sim)
        sim.pass_time(uint64(1500))
        for _ in range(5):await sim.farm_block(ACS.get_tree_hash())
        key=AugSchemeMPL.key_gen(b'synthetic Mainnet token owner only'*2)
        source=await launch(sim,client,key,'mainnet')
        other=await launch(sim,client,AugSchemeMPL.key_gen(b'synthetic Mainnet second owner'*2),'mainnet')
        source_hash=token_receive_inner(source,network='mainnet').get_tree_hash()
        destination=token_receive_inner(other,network='mainnet').get_tree_hash()
        with pytest.raises(ValueError,match='unsupported vault'):
            token_receive_inner(source,network='testnet11')
        testnet=await launch(sim,client,key,'testnet11')
        with pytest.raises(ValueError,match='unsupported vault'):
            token_receive_inner(testnet,network='mainnet')
        coin=next(r.coin for r in await client.get_coin_records_by_puzzle_hash(ACS.get_tree_hash(),include_spent_coins=False) if r.coin.amount>10000)
        funding=make_spend(coin,ACS,Program.to([[51,source_hash,5000],[51,ACS.get_tree_hash(),int(coin.amount)-5000]]))
        assert await client.push_tx(SpendBundle([funding],G2Element()))==OK
        await sim.farm_block()
        deposited=next(c for c in compute_additions(funding) if c.puzzle_hash==source_hash)
        transfer=build_vault_token_send(vault=source,inputs=[token_input_from_parent(deposited,None,funding)],asset_id=None,
            destination_inner_hash=destination,amount=4000,fee_mojos=7,timestamp=int(sim.timestamp),network='mainnet')
        assert transfer.asset_change==993
        # Exactly the same spends signed under Testnet fail on Mainnet.
        wrong=sign(transfer.spend_bundle,key,TESTNET)
        assert (await client.push_tx(wrong))[0]!=MempoolInclusionStatus.SUCCESS
        assert await client.push_tx(sign(transfer.spend_bundle,key,DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA))==OK
        await sim.farm_block()
        receipt=await client.get_coin_record_by_name(transfer.recipient_coin.name())
        assert receipt and not receipt.spent and receipt.coin.amount==4000
        assert (await client.push_tx(sign(transfer.spend_bundle,key,DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA)))[0]!=MempoolInclusionStatus.SUCCESS


@pytest.mark.asyncio
async def test_mainnet_cat_transfer_preserves_lineage_fee_change_and_recipient_control():
    async with SpendSim.managed(None,defaults=DEFAULT_CONSTANTS) as sim:
        client=SimClient(sim)
        sim.pass_time(uint64(1500))
        for _ in range(5):await sim.farm_block(ACS.get_tree_hash())
        keys=[AugSchemeMPL.key_gen(bytes([n])*32) for n in (71,72)]
        source,receiver=[await launch(sim,client,key,'mainnet') for key in keys]
        source_hash=token_receive_inner(source,network='mainnet').get_tree_hash()
        destination=token_receive_inner(receiver,network='mainnet').get_tree_hash()
        origin=next(r.coin for r in await client.get_coin_records_by_puzzle_hash(ACS.get_tree_hash(),include_spent_coins=False) if r.coin.amount>10000)
        tail=GENESIS_BY_ID_MOD.curry(origin.name())
        asset=tail.get_tree_hash()
        eve=Coin(origin.name(),construct_cat_puzzle(CAT_MOD,asset,ACS).get_tree_hash(),uint64(5000))
        funding=make_spend(origin,ACS,Program.to([[51,eve.puzzle_hash,5000],
            [51,source_hash,80],[51,ACS.get_tree_hash(),int(origin.amount)-5080]]))
        issued=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(eve,asset,ACS,
            Program.to([[51,source_hash,5000],[51,[],-113,tail,[]]]),limitations_program_reveal=tail)])
        assert await client.push_tx(SpendBundle([funding,*issued.coin_spends],G2Element()))==OK
        await sim.farm_block()
        parent=issued.coin_spends[0]
        deposited=next(c for c in compute_additions(parent) if c.puzzle_hash==token_output_hash(source_hash,asset))
        fee_coin=next(c for c in compute_additions(funding) if c.puzzle_hash==source_hash)
        transfer=build_vault_token_send(vault=source,
            inputs=[token_input_from_parent(deposited,asset,parent),token_input_from_parent(fee_coin,None,funding)],
            asset_id=asset,destination_inner_hash=destination,amount=4000,fee_mojos=7,
            timestamp=int(sim.timestamp),network='mainnet')
        assert transfer.asset_change==1000 and transfer.fee_change==73
        assert (await client.push_tx(sign(transfer.spend_bundle,keys[0],TESTNET)))[0]!=OK[0]
        signed=sign(transfer.spend_bundle,keys[0],DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA)
        assert await client.push_tx(signed)==OK
        await sim.farm_block()
        for coin in (transfer.recipient_coin,transfer.successor.coin,transfer.asset_change_coin,transfer.fee_change_coin):
            record=await client.get_coin_record_by_name(coin.name())
            assert record and not record.spent and record.coin==coin
        assert transfer.successor.coin.puzzle_hash==source.coin.puzzle_hash
        assert transfer.recipient_coin.puzzle_hash==token_output_hash(destination,asset)
        received_parent=next(s for s in signed.coin_spends if s.coin.name()==transfer.recipient_coin.parent_coin_info)
        onward=build_vault_token_send(vault=receiver,
            inputs=[token_input_from_parent(transfer.recipient_coin,asset,received_parent)],asset_id=asset,
            destination_inner_hash=ACS.get_tree_hash(),amount=4000,fee_mojos=0,
            timestamp=int(sim.timestamp),network='mainnet')
        assert await client.push_tx(sign(onward.spend_bundle,keys[1],DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA))==OK
        await sim.farm_block()
        assert (await client.get_coin_record_by_name(onward.recipient_coin.name())).coin==onward.recipient_coin


def test_additive_receiver_compiles_without_changing_genesis_inventory(tmp_path):
    from chia.wallet.puzzles import load_clvm
    source=Path(__file__).resolve().parents[1]/'solslot_puzzles'
    name='vault_token_owner_mainnet_v1.clsp';out=tmp_path/'compiled.hex'
    assert name not in PUZZLE_FILENAMES
    load_clvm.compile_clvm(source/name,out,search_paths=[source,Path(load_clvm.__file__).parent])
    assert out.read_text().strip()==(source/(name+'.hex')).read_text().strip()
    assert Program.from_bytes(bytes.fromhex(out.read_text())).get_tree_hash()==MAINNET_MODULE_HASH
    assert load_puzzle('vault_token_owner_v1.clsp').get_tree_hash()==MODULE_HASH
    assert vault_module('mainnet').get_tree_hash().hex()=='ae8e05a93d270ac44429a1d7e44cfc3c4e5c5a036c9ea33d1766ae81fbfe1a55'
