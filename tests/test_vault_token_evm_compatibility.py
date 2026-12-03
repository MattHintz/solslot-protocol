"""Bounded existing-ABI probe. This constructs no EVM token deposit or transfer."""
import json
import os
from hashlib import sha256
from pathlib import Path

import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.consensus.condition_tools import conditions_dict_for_solution
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.condition_opcodes import ConditionOpcode
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol
from chia.wallet.util.compute_additions import compute_additions
from chia_puzzles_py import programs as standard_puzzles
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_ints import uint64
from eth_keys import keys

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.vault_driver import signing_message_for_vault_spend
from solslot_puzzles.vault_token_transfers import token_receive_inner
from tests.test_generation_registry_native import b32


@pytest.mark.asyncio
async def test_existing_evm_owner_can_announce_one_signed_hash_but_cannot_use_native_token_or_paid_actions():
    receipts = []
    acs = Program.to(1)
    owner = keys.PrivateKey(bytes([79]) * 32)
    other = keys.PrivateKey(bytes([80]) * 32)
    public = owner.public_key.to_compressed_bytes()
    success = (MempoolInclusionStatus.SUCCESS, None)
    async with SpendSim.managed(None, defaults=DEFAULT_CONSTANTS) as sim:
        client = SimClient(sim)
        sim.pass_time(uint64(1500))
        for _ in range(5):
            await sim.farm_block(acs.get_tree_hash())
        for module in ('vault_singleton_inner_generation_v1.clsp', 'vault_holder_resale_v1.clsp'):
            origin = next(r.coin for r in await client.get_coin_records_by_puzzle_hash(
                acs.get_tree_hash(), include_spent_coins=False) if r.coin.amount > 2_000)
            launcher = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
            merkle = Program.to(public).get_tree_hash()
            built = vault_inner(vault_launcher_id=launcher, owner_pubkey=public, auth_type=3,
                members_merkle_root=merkle, pool_launcher_id=b32(23))
            mod = load_puzzle(module)
            inner = mod.curry(*built.uncurry()[1].as_iter())
            conditions, launch = launch_conditions_and_coinsol(origin, inner, [], uint64(1))
            payment = make_spend(origin, acs, Program.to([*conditions, [51, acs.get_tree_hash(), int(origin.amount)-1]]))
            assert await client.push_tx(SpendBundle([payment, launch], G2Element())) == success
            await sim.farm_block()
            vault = SingletonTip(launcher, inner, compute_additions(launch)[0], launch).validate()
            with pytest.raises(ValueError, match='BLS'):
                token_receive_inner(vault)
            # A test marker is the authorized value of the existing DEED deposit
            # opcode. There are no asset coins, and this does not authorize a payment.
            marker = Program.to([b'TEST_EXISTING_EVM_OWNER_AUTH', b32(81)]).get_tree_hash()
            now = int(sim.timestamp)
            def signed_hash(key, arg):
                return key.sign_msg_hash(signing_message_for_vault_spend(b'o', arg, vault.coin.name())).to_bytes()[:64]
            def spend(action, params):
                return vault.spend(Program.to([vault.coin.name(), inner.get_tree_hash(), 1, action, params]))
            def bundle(s):
                return SpendBundle([s], G2Element())
            sig = signed_hash(owner, marker)
            assert (await client.push_tx(bundle(spend(b'o', [marker, now, signed_hash(other, marker)]))))[0] != success[0]
            assert (await client.push_tx(bundle(spend(b'o', [b32(81), now, sig]))))[0] != success[0]
            assert (await client.push_tx(bundle(spend(b'k', [mod.get_tree_hash(), public, 3, merkle, [0], now, sig]))))[0] != success[0]
            # A paid resale candidate has an explicit BLS guard before every
            # sale action. Exercise a correctly shaped cancel request against it.
            if module == 'vault_holder_resale_v1.clsp':
                assert (await client.push_tx(bundle(spend(b'C', [marker, now+120]))))[0] != success[0]
            authentic = spend(b'o', [marker, now, sig])
            on_chain = conditions_dict_for_solution(authentic.puzzle_reveal, authentic.solution, 11_000_000_000)
            announces = [c.vars[0] for c in on_chain[ConditionOpcode.CREATE_PUZZLE_ANNOUNCEMENT]]
            assert announces == [b'S' + Program.to([b'o', marker]).get_tree_hash()]
            # The pinned standard delegated-singleton program expects an entirely
            # different announcement. Testing the stock puzzle cannot accidentally
            # receive/lock funds because no coin is actually sent to this hash.
            standard = Program.from_bytes(standard_puzzles.P2_SINGLETON_VIA_DELEGATED_PUZZLE).curry(
                singleton_struct(launcher), Program.to([8]))
            delegated = Program.to((1, [[51, b32(82), 7]]))
            wants = standard.run(Program.to([[], inner.get_tree_hash(), delegated, [], b32(84)]))
            required = [c.at('rf').as_atom() for c in wants.as_iter() if c.first().as_int()==63]
            expected = Program.to([b32(84), delegated.get_tree_hash()]).get_tree_hash()
            available_id = sha256(vault.coin.puzzle_hash + announces[0]).digest()
            assert required == [sha256(vault.coin.puzzle_hash + expected).digest()]
            assert available_id != required[0] and len(announces[0]) == 33 and len(expected) == 32
            additions = compute_additions(authentic)
            assert len(additions) == 1 and additions[0].amount == 1 and additions[0].puzzle_hash == vault.coin.puzzle_hash
            assert await client.push_tx(bundle(authentic)) == success
            await sim.farm_block()
            record = await client.get_coin_record_by_name(additions[0].name())
            assert record and record.coin == additions[0] and record.spent_block_index == 0
            receipts.append({'vaultModule':module,'vaultModuleHash':mod.get_tree_hash().hex(),
                'originalVaultCoin':vault.coin.name().hex(),'sameStateVaultSuccessor':additions[0].name().hex(),
                'block':int(record.confirmed_block_index),'authorizedMarker':marker.hex(),
                'announcement':announces[0].hex(),'mode':'existing EIP-712 o deposit action',
                'amountMojos':1,'newTokenTransfers':0,'genericTokenAddressAvailable':False,
                'wrongSignatureRejected':True,'alteredMarkerRejected':True,'blsContinuationRejected':True,
                'standardDelegatedSingletonAnnouncementMismatch':True,
                'paidCancelBlockedForEvm':module=='vault_holder_resale_v1.clsp'})
    if directory := os.getenv('SOLSLOT_NATIVE_PROOF_DIR'):
        (Path(directory)/'native-evm-compatibility.json').write_text(json.dumps({
            'environment':'private Chia SpendSim, generated EVM owner only',
            'scope':'owner capability check, no new receiving puzzle, funds, assets, fee or external wallet',
            'vaults':receipts},indent=2)+'\n')
