"""Exercise native founder keys under the real Chia consensus signature verifier."""
from dataclasses import replace

import pytest
from chia._tests.util.spend_sim import SimClient, SpendSim
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import Coin, AugSchemeMPL, G1Element, G2Element, SpendBundle
from chia_rs.sized_ints import uint64
from eth_keys import keys

from solslot_puzzles.admin_authority_v3_driver import build_genesis_admin_authority_v3, daily_member_for_key
from solslot_puzzles.generation_admin_transactions import AdministratorIdentityTip, PreparedAdministratorAction, scoped_pause
from solslot_puzzles.generation_registry import Registry
from solslot_puzzles.generation_transactions import SingletonTip
from tests.test_admin_authority_v3 import _compressed_pubkey
from tests.test_generation_registry_native import b32


@pytest.mark.parametrize(('native_slots','co'), [((0,1,2),1), ((0,),2), ((1,),1), ((),2)])
@pytest.mark.asyncio
async def test_enrolled_wallets_authorize_onchain_without_a_second_wallet(native_slots,co):
    net = 'mainnet'  # consensus constants, using local simulated coins
    async with SpendSim.managed(None, defaults=DEFAULT_CONSTANTS) as sim:
        client, acs = SimClient(sim), Program.to(1)
        await sim.farm_block(acs.get_tree_hash())
        parent, reg_parent = [r.coin for r in await client.get_coin_records_by_puzzle_hash(acs.get_tree_hash())][:2]
        keys_by_slot = [AugSchemeMPL.key_gen(bytes([n+11])*32) if n in native_slots
                        else keys.PrivateKey(bytes([n+11])*32) for n in range(3)]
        daily = tuple(bytes(k.get_g1()) if n in native_slots else _compressed_pubkey(k) for n,k in enumerate(keys_by_slot))
        recovery = tuple(bytes(AugSchemeMPL.key_gen(bytes([n+51])*32).get_g1()) for n in range(3))
        authority = build_genesis_admin_authority_v3(parent_coin_id=parent.name(),network=net,
            daily_compressed_pubkeys=daily,recovery_bls_pubkeys=recovery,source_manifest_hash=b32(88),authority_puzzle_version=4)
        targets = [(authority.inner_puzzle, 1)] + [(i.custody_reveal, i.launcher_amount) for i in authority.identity_vaults]
        conditions, launches = [], []
        for inner, amount in targets:
            more, launch = launch_conditions_and_coinsol(parent, inner, [], uint64(amount))
            conditions.extend(more); launches.append(launch)
        conditions.append(Program.to([51, acs.get_tree_hash(), int(parent.amount) - sum(a for _,a in targets)]))
        rid = Coin(reg_parent.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
        registry = Registry(b32(1),rid,b32(2),authority.authority_launcher_id,())
        rc,rlaunch = launch_conditions_and_coinsol(reg_parent,registry.inner(),[],uint64(1))
        rc.append(Program.to([51, acs.get_tree_hash(), int(reg_parent.amount)-1]))
        launch_bundle = SpendBundle([make_spend(parent,acs,Program.to(conditions)),*launches,
                                    make_spend(reg_parent,acs,Program.to(rc)),rlaunch],G2Element())
        assert (await client.push_tx(launch_bundle))[0] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        reg = SingletonTip(rid,registry.inner(),compute_additions(rlaunch)[0],rlaunch)
        auth = SingletonTip(authority.authority_launcher_id,authority.inner_puzzle,compute_additions(launches[0])[0],launches[0])
        identities = tuple(AdministratorIdentityTip(i,compute_additions(sp)[0],sp) for i,sp in zip(authority.identity_vaults,launches[1:],strict=True))
        prepared = PreparedAdministratorAction(registry.generation,authority,auth,identities,reg.coin.puzzle_hash,
                                               'PAUSE_NEW_OPERATIONS',(0,3),0,co)
        signatures, displayed = {},{}
        for c in prepared.challenges():
            if c.slot in native_slots:
                displayed[c.slot] = prepared.signing_coin_spend(c.slot)
                with pytest.raises(ValueError): c.typed_data()
                assert c.signer_type == 'chia_bls'
                assert c.signing_message == c.delegated_hash + c.coin_id + DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
                signatures[c.slot] = bytes(AugSchemeMPL.sign(keys_by_slot[c.slot], c.signing_message))
            else:
                assert c.signer_type == 'evm' and c.typed_data()
                signatures[c.slot] = keys_by_slot[c.slot].sign_msg_hash(c.digest).to_bytes()
        for c in prepared.challenges():
            if c.slot in native_slots:
                for bad in (bytes(G2Element()),bytes(AugSchemeMPL.sign(keys_by_slot[c.slot],replace(c,network='testnet11').signing_message))):
                    with pytest.raises(ValueError): scoped_pause(registry,reg,prepared,{**signatures,c.slot:bad})
        with pytest.raises(ValueError): scoped_pause(registry,reg,prepared,{0:signatures[0]})
        with pytest.raises(ValueError): scoped_pause(registry,reg,replace(prepared,subject=(0,1)),signatures)
        op,_,consent = scoped_pause(registry,reg,prepared,signatures)
        for slot in displayed:
            assert displayed[slot] in op.spends
        if displayed:
            assert consent.aggregated_signature != G2Element()
            assert (await client.push_tx(SpendBundle(list(op.spends),G2Element())))[0] == MempoolInclusionStatus.FAILED
        assert (await client.push_tx(op.bundle()))[0] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        assert (await client.get_coin_record_by_name(auth.coin.name())).spent
        assert not (await client.get_coin_record_by_name(consent.administrator.coin.name())).spent


def test_no_identity_point_or_recovery_reuse_at_enrollment():
    for key in (bytes(G1Element()), b'x'*48, b''):
        with pytest.raises(ValueError):
            daily_member_for_key('mainnet',key)
    k = [bytes(AugSchemeMPL.key_gen(bytes([i+11])*32).get_g1()) for i in range(6)]
    with pytest.raises(ValueError,match='independent'):
        build_genesis_admin_authority_v3(parent_coin_id=b32(1),network='mainnet',daily_compressed_pubkeys=k[:3],
            recovery_bls_pubkeys=[k[3],k[4],k[0]],source_manifest_hash=b32(5),authority_puzzle_version=4)
