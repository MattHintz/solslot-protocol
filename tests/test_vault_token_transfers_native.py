"""Publicly reproducible simulation. Generated keys and identities never leave the sim."""
from dataclasses import replace
import json
import os
from pathlib import Path
import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.util.bech32m import encode_puzzle_hash
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import Coin, AugSchemeMPL, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_token_transfers import *
from tests.test_generation_governance_native import generation
from tests.test_generation_primary_batch_native import prepare as prepare_real_sols
from tests.test_generation_registry_native import b32

OK = (MempoolInclusionStatus.SUCCESS,None)
ACS = Program.to(1)
T11_SIG = bytes32.from_hexstr('37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615')


async def origins(client):
    return [r.coin for r in await client.get_coin_records_by_puzzle_hash(ACS.get_tree_hash(),include_spent_coins=False)
            if r.coin.amount > 2_000_000]


async def launch_vault(sim,client,key,*,custom=None):
    origin=(await origins(client))[-1]
    launcher=Coin(origin.name(),SINGLETON_LAUNCHER_HASH,uint64(1)).name()
    pub=bytes(key.get_g1())
    inner=vault_inner(vault_launcher_id=launcher,owner_pubkey=pub,auth_type=1,
        members_merkle_root=Program.to(pub).get_tree_hash(),pool_launcher_id=b32(23))
    if custom is not None:inner=custom(inner)
    conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
    spend=make_spend(origin,ACS,Program.to([*conditions,[51,ACS.get_tree_hash(),int(origin.amount)-1]]))
    assert await client.push_tx(SpendBundle([spend,launch],G2Element()))==OK
    await sim.farm_block()
    return SingletonTip(launcher,inner,compute_additions(launch)[0],launch).validate()


async def fund(sim,client,vault,amounts,asset=None):
    origin=(await origins(client))[-1]
    ph=token_receive_inner(vault).get_tree_hash()
    total=sum(amounts)
    if asset is None:
        funding=make_spend(origin,ACS,Program.to([[51,ph,i,[ph]] for i in amounts]+[[51,ACS.get_tree_hash(),int(origin.amount)-total]]))
        spends=[funding]
    else:
        tail=GENESIS_BY_ID_MOD.curry(origin.name()); asset=tail.get_tree_hash()
        eve=Coin(origin.name(),construct_cat_puzzle(CAT_MOD,asset,ACS).get_tree_hash(),uint64(total))
        funding=make_spend(origin,ACS,Program.to([[51,eve.puzzle_hash,total],[51,ACS.get_tree_hash(),int(origin.amount)-total]]))
        issue=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(eve,asset,ACS,
            Program.to([[51,ph,i,[ph]] for i in amounts]+[[51,[],-113,tail,[]]]),limitations_program_reveal=tail)])
        spends=[funding,*issue.coin_spends]
    assert await client.push_tx(SpendBundle(spends,G2Element()))==OK
    await sim.farm_block()
    leaves=[c for c in compute_additions(spends[-1]) if c.puzzle_hash==token_output_hash(ph,asset)]
    assert sorted(int(c.amount) for c in leaves)==sorted(amounts)
    return [token_input_from_parent(c,asset,spends[-1]) for c in leaves]


def signed(sim,bundle,key,wrong=False):
    signatures=[]
    for spend in bundle.coin_spends:
        conditions=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,11_000_000_000)
        pairs=pkm_pairs_for_conditions_dict(conditions,spend.coin,sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA)
        assert len(pairs)==1
        for pk,message in pairs:
            if not wrong:assert pk==key.get_g1()
            signatures.append(AugSchemeMPL.sign(key,message))
    return SpendBundle(bundle.coin_spends,AugSchemeMPL.aggregate(signatures))


def hex0(b):return '0x'+bytes(b).hex()
def read_coin(c):
    return {'coinId':hex0(c.name()),'parent':hex0(c.parent_coin_info),'puzzleHash':hex0(c.puzzle_hash),'amount':str(c.amount)}
def write_receipt(name,result):
    if os.getenv('SOLSLOT_NATIVE_PROOF_DIR'):
        p=Path(os.environ['SOLSLOT_NATIVE_PROOF_DIR']);p.mkdir(parents=True,exist_ok=True)
        (p/('native-'+name+'.json')).write_text(json.dumps(result,indent=2)+'\n')


def reviewed_fields(vault,transfer,asset,recipient,sim):
    decoded=[]
    for coin,tail,value,outputs,fee in transfer.rows:
        decoded.append({'coinId':hex0(coin),'assetId':hex0(tail) if tail else 'xch','amount':str(value),
                        'outputs':[{'innerPuzzleHash':hex0(h),'amount':str(a)} for h,a in outputs],'feeMojos':str(fee)})
    return {'sourceVault':hex0(vault.launcher_id),'senderVaultCoin':read_coin(vault.coin),
        'sourceAddress':encode_puzzle_hash(token_receive_inner(vault).get_tree_hash(),'txch'),
        'ownerModuleHash':hex0(MODULE_HASH),'assetId':hex0(asset) if asset else 'xch','recipient':hex0(recipient),
        'timestamp':transfer.expires_at-120,'expiresAt':transfer.expires_at,'rows':decoded,
        'receiveInnerHash':hex0(token_receive_inner(vault).get_tree_hash()),
        'sourceVaultInnerHash':hex0(vault.inner.get_tree_hash()),'sourceVaultPubKey':hex0(list(vault.inner.uncurry()[1].as_iter())[1].as_atom()),
        'operationHash':hex0(transfer.operation_hash),'simSigAdditionalData':hex0(sim.defaults.AGG_SIG_ME_ADDITIONAL_DATA),
        'unsignedSpendBundle':transfer.spend_bundle.to_json_dict()}


@pytest.mark.asyncio
@pytest.mark.parametrize('mode',['xch','cat'])
async def test_receive_and_send_after_funding_exact_outputs_fee_and_change(mode):
    const=DEFAULT_CONSTANTS.replace(AGG_SIG_ME_ADDITIONAL_DATA=T11_SIG)
    async with SpendSim.managed(None,defaults=const) as sim:
        client=SimClient(sim)
        sim.pass_time(uint64(1500))
        for _ in range(5):await sim.farm_block(ACS.get_tree_hash())
        keys=[AugSchemeMPL.key_gen(bytes([n])*32) for n in (41,67)]
        source,receiver=[await launch_vault(sim,client,k) for k in keys]
        recipient=token_receive_inner(receiver).get_tree_hash()
        inp=await fund(sim,client,source,[107,121],asset=mode=='cat' or None)
        fee_in=(await fund(sim,client,source,[27,39])) if mode=='cat' else []
        asset=inp[0].asset_id
        args=dict(vault=source,inputs=[*inp,*fee_in],asset_id=asset,destination_inner_hash=recipient,
                  amount=181,fee_mojos=11,timestamp=int(sim.timestamp))
        transfer=build_vault_token_send(**args)
        assert transfer.asset_change==(47 if asset else 36)
        assert transfer.fee_change==(55 if asset else 0)
        bundle=signed(sim,transfer.spend_bundle,keys[0])
        assert (await client.push_tx(signed(sim,transfer.spend_bundle,keys[1],True)))[0]!=OK[0]
        assert (await client.push_tx(transfer.spend_bundle))[0]!=OK[0]
        assert (await client.push_tx(signed(sim,build_vault_token_send(**{**args,'timestamp':int(sim.timestamp)-121}).spend_bundle,keys[0])))[0]!=OK[0]
        for i in range(len(bundle.coin_spends)):
            # Real valid signatures for the remaining legs. The singleton alone
            # is intentionally an independently permitted, economically empty
            # self-continuation; any transferable asset spend requires it.
            subset=[s for j,s in enumerate(bundle.coin_spends) if j!=i]
            assert (await client.push_tx(signed(sim,SpendBundle(subset,G2Element()),keys[0])))[0]!=OK[0]
        for fields in ({'destination_inner_hash':b32(90)},{'amount':180},{'fee_mojos':12},{'timestamp':int(sim.timestamp)+1}):
            changed=build_vault_token_send(**{**args,**fields})
            assert changed.operation_hash!=transfer.operation_hash
            assert (await client.push_tx(SpendBundle(changed.spend_bundle.coin_spends,bundle.aggregated_signature)))[0]!=OK[0]
        for mutation in ({'inputs':[*inp,*fee_in,inp[0]]},{'asset_id':b32(99)},
                {'inputs':[replace(inp[0],coin=Coin(inp[0].coin.parent_coin_info,puzzle_for_p2_vault(source.launcher_id).get_tree_hash(),inp[0].coin.amount)),*inp[1:],*fee_in]},
                {'amount':0},{'amount':2**64},{'amount':True},{'amount':999_999},{'destination_inner_hash':bytes32.zeros},
                {'vault':receiver},{'destination_inner_hash':token_receive_inner(source).get_tree_hash()}):
            with pytest.raises((ValueError,TypeError)):build_vault_token_send(**{**args,**mutation})
        if asset:
            with pytest.raises(ValueError):build_vault_token_send(**{**args,'inputs':inp})
            with pytest.raises(ValueError):build_vault_token_send(**{**args,'inputs':[replace(inp[0],lineage=None),inp[1],*fee_in]})
        check=reviewed_fields(source,transfer,asset,recipient,sim)
        check.update(aggregateSignature=hex0(bundle.aggregated_signature),signedBundleId=hex0(bundle.name()),
            recipientCoinId=hex0(transfer.recipient_coin.name()),successorVaultCoinId=hex0(transfer.successor.coin.name()),
            assetChangeCoinId=hex0(transfer.asset_change_coin.name()) if transfer.asset_change_coin else None,
            feeChangeCoinId=hex0(transfer.fee_change_coin.name()) if transfer.fee_change_coin else None)
        assert await client.push_tx(bundle)==OK
        await sim.farm_block()
        for c in [transfer.recipient_coin,transfer.successor.coin,transfer.asset_change_coin,transfer.fee_change_coin]:
            if c is not None:
                record=await client.get_coin_record_by_name(c.name());assert record and not record.spent and record.coin==c
        for s in bundle.coin_spends:assert (await client.get_coin_record_by_name(s.coin.name())).spent
        parent=next(s for s in bundle.coin_spends if s.coin.name()==transfer.recipient_coin.parent_coin_info)
        received=token_input_from_parent(transfer.recipient_coin,asset,parent)
        # Recipient controls this on-chain output and can pay another party.
        back=build_vault_token_send(vault=receiver,inputs=[received],asset_id=asset,
            destination_inner_hash=ACS.get_tree_hash(),amount=181,fee_mojos=0,timestamp=int(sim.timestamp))
        assert await client.push_tx(signed(sim,back.spend_bundle,keys[1]))==OK
        await sim.farm_block()
        assert (await client.get_coin_record_by_name(back.recipient_coin.name())).coin==back.recipient_coin
        assert (await client.push_tx(bundle))[0]!=OK[0]
        write_receipt(mode,{'environment':'isolated SpendSim, Testnet11 BLS additional data; no public funds',
            'depositAmounts':[107,121],'amountSent':181,'networkFee':11,'assetChange':transfer.asset_change,
            'feeChange':transfer.fee_change,'feeInputs':[27,39] if asset else [],'confirmedBundleId':hex0(bundle.name()),
            'recipientCoin':read_coin(transfer.recipient_coin),'recipientResent':read_coin(back.recipient_coin),
            'height':int((await client.get_coin_record_by_name(transfer.recipient_coin.name())).confirmed_block_index),
            'unchangedVaultPuzzle':source.coin.puzzle_hash==transfer.successor.coin.puzzle_hash,'browserFixture':check})


@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch'],indirect=True)
async def test_genuine_governed_sols_from_whole_deed_batch_to_vault_then_another_holder(generation):
    c=generation;sim,client=c['sim'],c['client']
    keys=[AugSchemeMPL.key_gen(bytes([n])*32) for n in (55,56)]
    source,receiver=[await launch_vault(sim,client,k) for k in keys]
    src=token_receive_inner(source).get_tree_hash();dest=token_receive_inner(receiver).get_tree_hash()
    c['sols_buyer_destination']=src
    settlement,bundle,kwargs,*_=await prepare_real_sols(c,True)
    assert await client.push_tx(bundle)==OK
    await sim.farm_block()
    tail=c['pool'].permanent.permanent_rules.sols_tail_hash
    assert tail==load_puzzle('generation_sols_tail_v1.clsp').curry(
        singleton_struct(c['pool'].launcher_id).first(),c['pool'].launcher_id,
        SINGLETON_LAUNCHER_HASH).get_tree_hash()
    ph=token_output_hash(src,tail)
    deposits=[r.coin for r in await client.get_coin_records_by_puzzle_hash(ph,include_spent_coins=False)]
    assert sorted(x.amount for x in deposits)==[300300,600600]
    inputs=[token_input_from_parent(coin,tail,next(s for s in bundle.coin_spends if s.coin.name()==coin.parent_coin_info)) for coin in deposits]
    transfer=build_vault_token_send(vault=source,inputs=inputs,asset_id=tail,destination_inner_hash=dest,
                                    amount=777777,fee_mojos=0,timestamp=int(sim.timestamp))
    assert transfer.asset_change==123123
    signed_transfer=signed(sim,transfer.spend_bundle,keys[0])
    assert await client.push_tx(signed_transfer)==OK
    await sim.farm_block()
    minted=await client.get_coin_record_by_name(settlement.backing_coin.name())
    assert minted and not minted.spent
    with pytest.raises(ValueError, match='deposit puzzle'):
        TokenInput(minted.coin,None).check(token_receive_inner(source))
    # No listed existing SGT holdings can be treated as an ordinary CAT2.
    for governed in c['issue'].coins:
        with pytest.raises(ValueError, match='deposit puzzle'):
            TokenInput(governed,c['bindings'].tail_hash).check(token_receive_inner(source))
    record=await client.get_coin_record_by_name(transfer.recipient_coin.name())
    assert record and not record.spent and record.coin.puzzle_hash==token_output_hash(dest,tail)
    assert (await client.get_coin_record_by_name(transfer.asset_change_coin.name())).coin.amount==123123
    # The earlier deed swap pays a different, pool-bound owner. It is not a
    # balance for this transferable address and cannot become a selected input.
    from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner
    restricted=puzzle_for_vault_sols_inner(config=c['pool'].config(),vault_launcher_id=source.launcher_id)
    assert restricted!=token_receive_inner(source)
    with pytest.raises(ValueError,match='deposit puzzle'):
        replace(inputs[0],coin=Coin(inputs[0].coin.parent_coin_info,token_output_hash(restricted.get_tree_hash(),tail),inputs[0].coin.amount)).check(token_receive_inner(source))
    write_receipt('sols',{'environment':'isolated SpendSim with generated keys and real protocol TAIL; no public funds',
        'source':'two original buyer Offers; whole governed SmartDeed acquired for generation pool',
        'batchId':hex0(bundle.name()),'poolLauncherId':hex0(c['pool'].launcher_id),
        'deedReserveCoin':read_coin(minted.coin),'sourceVault':hex0(source.launcher_id),'recipientVault':hex0(receiver.launcher_id),
        'solsTail':hex0(tail),'depositedAtomic':['300300','600600'],'sentAtomic':'777777','changeAtomic':'123123',
        'legacyPoolOwnerDifferent':True,'transferId':hex0(signed_transfer.name()),
        'height':int(record.confirmed_block_index),'recipientCoin':read_coin(record.coin)})


@pytest.mark.asyncio
async def test_receive_address_survives_valid_owner_rotation_and_old_owner_cannot_send():
    async with SpendSim.managed(None,defaults=DEFAULT_CONSTANTS) as sim:
        client=SimClient(sim);sim.pass_time(uint64(2000))
        for _ in range(6):await sim.farm_block(ACS.get_tree_hash())
        before,after=[AugSchemeMPL.key_gen(bytes([n])*32) for n in (40,41)]
        vault=await launch_vault(sim,client,before)
        deposit=await fund(sim,client,vault,[400])
        mod,args=vault.inner.uncurry();parts=list(args.as_iter())
        previous=token_receive_inner(vault)
        pub=bytes(after.get_g1());root=Program.to(pub).get_tree_hash()
        changed=mod.curry(parts[0],pub,1,root,*parts[4:])
        request=vault.spend(Program.to([vault.coin.name(),vault.inner.get_tree_hash(),1,b'k',
            [mod.get_tree_hash(),pub,1,root,[0],int(sim.timestamp),b'']]))
        assert await client.push_tx(signed(sim,SpendBundle([request],G2Element()),before))==OK
        await sim.farm_block()
        rotated=vault.advanced(request,changed)
        assert token_receive_inner(rotated)==previous
        common=dict(inputs=deposit,asset_id=None,destination_inner_hash=ACS.get_tree_hash(),
            amount=120,fee_mojos=2,timestamp=int(sim.timestamp))
        stale=build_vault_token_send(vault=vault,**common)
        assert (await client.push_tx(signed(sim,stale.spend_bundle,before)))[0]!=OK[0]
        current=build_vault_token_send(vault=rotated,**common)
        assert (await client.push_tx(signed(sim,current.spend_bundle,before,True)))[0]!=OK[0]
        bundle=signed(sim,current.spend_bundle,after)
        assert await client.push_tx(bundle)==OK;await sim.farm_block()
        assert (await client.get_coin_record_by_name(current.recipient_coin.name())).coin.amount==120
        write_receipt('rotation',{'environment':'isolated SpendSim, generated keys','launcherId':hex0(vault.launcher_id),
            'receiveInnerHash':hex0(previous.get_tree_hash()),'oldKeyRejected':True,'oldSingletonTipRejected':True,
            'sameAddressAfterRotation':True,'confirmedSuccessor':read_coin(current.successor.coin),
            'newOwnerTransferId':hex0(bundle.name())})


@pytest.mark.asyncio
async def test_address_not_offered_for_unusable_or_unsupported_vault():
    async with SpendSim.managed(None,defaults=DEFAULT_CONSTANTS) as sim:
        client=SimClient(sim)
        for _ in range(6):await sim.farm_block(ACS.get_tree_hash())
        k=AugSchemeMPL.key_gen(b'9'*32)
        def change(index,value):
            def replace_arg(inner):
                mod,args=inner.uncurry();parts=list(args.as_iter());parts[index]=value
                return mod.curry(*parts)
            return replace_arg
        for invalid,diagnosis in (
            (change(2,3),'supported BLS vault'),
            (change(3,b32(108)),'membership path'),
            (change(4,b32(112)),'empty identity'),
            (lambda _:ACS,'unsupported vault generation')):
            x=await launch_vault(sim,client,k,custom=invalid)
            with pytest.raises(ValueError,match=diagnosis):token_receive_inner(x)
