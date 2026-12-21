"""Native ID ancestry and exact-input recipient consent, using synthetic keys."""

import pytest
from chia._tests.util.spend_sim import SpendSim, SimClient
from chia.consensus.default_constants import DEFAULT_CONSTANTS as base
from chia_rs.sized_bytes import bytes32

DEFAULT_CONSTANTS = base.replace(
    AGG_SIG_ME_ADDITIONAL_DATA=bytes32.fromhex(
        "37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615"
    )
)
from chia.consensus.condition_tools import (
    conditions_dict_for_solution,
    pkm_pairs_for_conditions_dict,
)
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    SINGLETON_MOD,
    launch_conditions_and_coinsol,
)
from chia_rs import Coin, SpendBundle, G2Element, AugSchemeMPL
from chia_rs.sized_ints import uint64
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_vault import vault_inner as old_vault_inner
from solslot_puzzles.generation_transactions import SingletonTip
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from chia.wallet.util.compute_additions import compute_additions
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    puzzle_for_singleton,
    solution_for_singleton,
    lineage_proof_for_coinsol,
)


def b32(n):
    return bytes32(bytes([n]) * 32)


class Singleton:
    def __init__(self, inner, launch_spend):
        self.launcher = launch_spend.coin.name()
        self.inner = inner
        self.parent = launch_spend
        self.coin = compute_additions(launch_spend)[0]

    def spend(self, solution):
        return make_spend(
            self.coin,
            puzzle_for_singleton(self.launcher, self.inner),
            solution_for_singleton(
                lineage_proof_for_coinsol(self.parent), uint64(1), solution
            ),
        )

    def advance(self, spend, inner):
        self.coin = next(c for c in compute_additions(spend) if c.amount == 1)
        assert (
            self.coin.puzzle_hash
            == puzzle_for_singleton(self.launcher, inner).get_tree_hash()
        )
        self.inner, self.parent = inner, spend


def signed(spends, keys):
    signatures = []
    for spend in spends:
        conditions = conditions_dict_for_solution(
            spend.puzzle_reveal, spend.solution, 11_000_000_000
        )
        for key, message in pkm_pairs_for_conditions_dict(
            conditions, spend.coin, DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
        ):
            signatures.append(
                AugSchemeMPL.sign(
                    next(sk for sk in keys if sk.get_g1() == key), message
                )
            )
    return SpendBundle(spends, AugSchemeMPL.aggregate(signatures))


def tip(v):
    return SingletonTip(v.launcher, v.inner, v.coin, v.parent)


def fresh_vault_inner(**kw):
    _, args = old_vault_inner(**kw).uncurry()
    return load_puzzle("vault_holder_resale_v1.clsp").curry(*args.as_iter())


from contextlib import asynccontextmanager


@asynccontextmanager
async def verified_sale_fixture(*, synthetic_funding=False, network='testnet11', auth_types=(1,1)):
    from eth_keys import keys as evm_keys
    from solslot_puzzles.eip712_helpers import genesis_challenge_for_network
    from solslot_puzzles.vault_driver import signing_message_for_vault_spend
    if network not in ('testnet11','mainnet') or len(auth_types)!=2 or any(a not in (1,3) for a in auth_types):
        raise ValueError('Exact fixture network and supported owner proofs required')
    constants=DEFAULT_CONSTANTS.replace(AGG_SIG_ME_ADDITIONAL_DATA=genesis_challenge_for_network(network))
    def inner_for(**kwargs):
        return old_vault_inner(network='mainnet',**kwargs) if network=='mainnet' else fresh_vault_inner(**kwargs)
    def sign(spends, keys):
        signatures=[]
        for spend in spends:
            conditions=conditions_dict_for_solution(spend.puzzle_reveal,spend.solution,11_000_000_000)
            for public,message in pkm_pairs_for_conditions_dict(conditions,spend.coin,constants.AGG_SIG_ME_ADDITIONAL_DATA):
                signatures.append(AugSchemeMPL.sign(next(k for k in keys if k.get_g1()==public),message))
        return SpendBundle(spends,AugSchemeMPL.aggregate(signatures))
    async with SpendSim.managed(None, defaults=constants) as sim:
        client = SimClient(sim)
        acs = Program.to(1)
        for _ in range(5):
            await sim.farm_block(acs.get_tree_hash())
        origins = [
            r.coin
            for r in await client.get_coin_records_by_puzzle_hash(
                acs.get_tree_hash(), include_spent_coins=False
            )
        ]
        keys = [AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (41, 42)]
        evm=[evm_keys.PrivateKey(bytes([n])*32) for n in (41,42)]
        public = [bytes(keys[i].get_g1()) if kind==1 else evm[i].public_key.to_compressed_bytes() for i,kind in enumerate(auth_types)]
        def owner_signature(i, action, value, coin):
            return b'' if auth_types[i]==1 else evm[i].sign_msg_hash(signing_message_for_vault_spend(action,value,coin,network=network)).to_bytes()[:64]
        validator_keys = [
            AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (111, 112, 113)
        ]
        validator_public = tuple(bytes(k.get_g1()) for k in validator_keys)
        from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash

        bridge_policy = make_bridge_policy_hash(validator_public, 2)
        vaults = []
        launches = []
        empty_args = []
        for i in range(2):
            origin = origins[i]
            launcher = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
            params = dict(
                vault_launcher_id=launcher,
                owner_pubkey=public[i],
                auth_type=auth_types[i],
                members_merkle_root=Program.to(public[i]).get_tree_hash(),
                pool_launcher_id=b32(15),
                zkpassport_bridge_policy_hash=bridge_policy,
            )
            empty_args.append(params)
            inner = inner_for(**params)
            conditions, launch = launch_conditions_and_coinsol(
                origin, inner, [], uint64(1)
            )
            conditions.append(
                Program.to([51, acs.get_tree_hash(), int(origin.amount) - 1])
            )
            launches.extend([make_spend(origin, acs, Program.to(conditions)), launch])
            vaults.append(Singleton(inner, launch))
        assert (await client.push_tx(SpendBundle(launches, G2Element())))[
            0
        ] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        # A malformed initially-stamped vault may exist as an output, but no
        # first spend can authenticate it or launder it into a successor.
        origin = origins[2]
        launcher = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
        fake = inner_for(
            **{
                **empty_args[0],
                "vault_launcher_id": launcher,
                "identity_attest_root": b32(22),
            }
        )
        conditions, launch = launch_conditions_and_coinsol(origin, fake, [], uint64(1))
        conditions.append(Program.to([51, acs.get_tree_hash(), int(origin.amount) - 1]))
        assert (
            await client.push_tx(
                SpendBundle(
                    [make_spend(origin, acs, Program.to(conditions)), launch],
                    G2Element(),
                )
            )
        )[0] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        forged = Singleton(fake, launch)
        attempted = forged.spend(
            Program.to(
                [
                    forged.coin.name(),
                    fake.get_tree_hash(),
                    1,
                    b"t",
                    [
                        vaults[0].coin.puzzle_hash,
                        vaults[0].coin.name(),
                        b32(24),
                        b32(25),
                        int(sim.timestamp),
                        b"",
                    ],
                ]
            )
        )
        with pytest.raises(ValueError):
            sign([attempted], keys)
        from solslot_puzzles.generation_vault_identity import (
            build_generation_identity_bundle,
        )
        from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
            lineage_proof_for_coinsol,
        )

        for i, vault in enumerate(vaults):
            root = b32(30 + i)
            origin = origins[3 + i]
            bridge = Coin(origin.name(), bridge_policy, uint64(1))
            fund = make_spend(
                origin,
                acs,
                Program.to(
                    [
                        [51, bridge_policy, 1],
                        [51, acs.get_tree_hash(), int(origin.amount) - 1],
                    ]
                ),
            )
            assert (await client.push_tx(SpendBundle([fund], G2Element())))[
                0
            ] == MempoolInclusionStatus.SUCCESS
            await sim.farm_block()
            # Build the existing bridge/permitted stamp for the original vault ABI,
            # then attach the identical bridge spend to the new vault's z solution.
            # The node must validate the bridge's cross-announcements and lineage.
            from solslot_puzzles.zkpassport_bridge_driver import (
                build_bridge_and_vault_update_identity_bundle,
            )

            built = build_bridge_and_vault_update_identity_bundle(
                bridge_parent_id=origin.name(),
                bridge_amount=1,
                validator_pubkeys=validator_public,
                threshold=2,
                signer_indices=(0, 1),
                vault_coin=vault.coin,
                vault_launcher_id=vault.launcher,
                owner_pubkey_bytes=public[i],
                auth_type=auth_types[i],
                members_merkle_root=Program.to(public[i]).get_tree_hash(),
                pool_launcher_id=b32(15),
                new_identity_attest_root=root,
                attestation_leaf_hash=root,
                scoped_nullifier=b32(60 + i),
                nullifier_type=1,
                service_scope_hash=b32(62),
                service_subscope_hash=b32(63),
                proof_timestamp=int(sim.timestamp),
                current_timestamp=int(sim.timestamp),
                lineage_proof=lineage_proof_for_coinsol(vault.parent),
                signature_data=owner_signature(i,b'z',root,vault.coin.name()),
            )
            assert built.bridge.coin_spend.coin == bridge
            vault_spend = vault.spend(
                Program.to(
                    [
                        vault.coin.name(),
                        vault.inner.get_tree_hash(),
                        1,
                        b"z",
                        [
                            vault.inner.uncurry()[0].get_tree_hash(),
                            root,
                            origin.name(),
                            1,
                            int(sim.timestamp),
                            owner_signature(i,b'z',root,vault.coin.name()),
                        ],
                    ]
                )
            )

            assert (
                await client.push_tx(
                    sign(
                        [built.bridge.coin_spend, vault_spend], [*keys, *validator_keys]
                    )
                )
            )[0] == MempoolInclusionStatus.SUCCESS
            await sim.farm_block()
            vault.advance(
                vault_spend,
                inner_for(**empty_args[i], identity_attest_root=root),
            )
        # Use the actual DID-curried SmartDeed launcher ABI. The authority
        # itself is synthetic ACS here; this is not a complete genesis/mint.
        from hashlib import sha256

        available = [
            r.coin
            for r in await client.get_coin_records_by_puzzle_hash(
                acs.get_tree_hash(), include_spent_coins=False
            )
            if r.coin.amount > 2
        ]
        origin, deed_origin = available[-2:]
        conditions, mint_launch = launch_conditions_and_coinsol(
            origin, acs, [], uint64(1)
        )
        conditions.append(Program.to([51, acs.get_tree_hash(), int(origin.amount) - 1]))
        assert (
            await client.push_tx(
                SpendBundle(
                    [make_spend(origin, acs, Program.to(conditions)), mint_launch],
                    G2Element(),
                )
            )
        )[0] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        mint_authority = Singleton(acs, mint_launch)
        held = puzzle_for_p2_vault(vaults[0].launcher)
        launcher_puzzle = load_puzzle("singleton_launcher_with_did.clsp").curry(
            singleton_struct(mint_authority.launcher)
        )
        launcher_coin = Coin(
            deed_origin.name(), launcher_puzzle.get_tree_hash(), uint64(1)
        )
        structure = Program.to(
            (
                singleton_struct(mint_authority.launcher).first(),
                (launcher_coin.name(), launcher_puzzle.get_tree_hash()),
            )
        )
        full = SINGLETON_MOD.curry(structure, held)
        solution = Program.to([acs.get_tree_hash(), full.get_tree_hash(), 1, []])
        launch = make_spend(launcher_coin, launcher_puzzle, solution)
        funding = make_spend(
            deed_origin,
            acs,
            Program.to(
                [
                    [51, launcher_coin.puzzle_hash, 1],
                    [51, acs.get_tree_hash(), int(deed_origin.amount) - 1],
                    [
                        61,
                        sha256(
                            launcher_coin.name() + solution.get_tree_hash()
                        ).digest(),
                    ],
                ]
            ),
        )
        consent = mint_authority.spend(
            Program.to([[62, full.get_tree_hash()], [51, acs.get_tree_hash(), 1]])
        )
        assert (
            await client.push_tx(SpendBundle([funding, launch, consent], G2Element()))
        )[0] == MempoolInclusionStatus.SUCCESS
        await sim.farm_block()
        deed = HeldSmartDeedTip(
            mint_authority.launcher,
            launcher_coin.name(),
            held,
            Coin(launcher_coin.name(), full.get_tree_hash(), uint64(1)),
            launch,
        ).validate()
        with pytest.raises(ValueError):
            SingletonTip(
                deed.launcher_id, deed.inner, deed.coin, deed.parent
            ).validate()
        sim.pass_time(uint64(600))
        await sim.farm_block()
        from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
            puzzle_for_pk,
            puzzle_for_synthetic_public_key,
        )

        p2 = puzzle_for_synthetic_public_key if synthetic_funding else puzzle_for_pk
        payer = p2(keys[1].get_g1()).get_tree_hash()
        await sim.farm_block(p2(keys[0].get_g1()).get_tree_hash())
        await sim.farm_block(payer)
        await sim.farm_block(payer)
        funds = [
            r.coin
            for r in await client.get_coin_records_by_puzzle_hash(
                payer, include_spent_coins=False
            )
            if r.coin.amount > 1000
        ]
        yield sim, client, [tip(v) for v in vaults], deed, [keys[i] if a==1 else evm[i] for i,a in enumerate(auth_types)], funds[0]
