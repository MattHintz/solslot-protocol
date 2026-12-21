"""Native synthetic Mainnet action world using the existing reviewed generation fixture.

The administrator ACS isolates holder protocol behavior; this is not a claim
about production genesis or its treasury. Mainnet mint, vault, pool and vote
kernels execute on a real local SpendSim with explicit Mainnet domains.
"""
from dataclasses import replace
from copy import copy

import pytest
import pytest_asyncio
from chia._tests.util.spend_sim import SimClient, SpendSim
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, launch_conditions_and_coinsol
from chia_rs import Coin, G2Element, SpendBundle, AugSchemeMPL
from chia_rs.sized_ints import uint64
from eth_keys import keys

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_governance import Governance, ballot_witnesses
from solslot_puzzles.generation_registry import Component, CodeChange, Registry, UpgradePlan, inner_solution
from solslot_puzzles.generation_sgt import GenesisIssuancePlan, build_initial_issuance, ledger_inner, transition_digest, transition_witness
from solslot_puzzles.holdings import HoldingKind
from solslot_puzzles.generation_vault import vault_inner, sgt_owner, authorization_solution, authorization_hash, owner_solution, signing_digest
from solslot_puzzles.vault_driver import one_leaf_merkle_root
from solslot_puzzles.generation_parameters import GenerationParameters
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_pool import GenerationPool
from tests.test_admin_authority_v3 import _compressed_pubkey
from tests.test_generation_registry_native import Singleton, b32, authorize


@pytest_asyncio.fixture
async def mainnet_generation(request):
    async with SpendSim.managed(None, defaults=DEFAULT_CONSTANTS) as sim:
        client = SimClient(sim)
        acs = Program.to(1)
        for _ in range(18 if getattr(request,'param',False) in ('mint','batch','batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale') else 6 if getattr(request,'param',False)=='rewards' else 4): await sim.farm_block(acs.get_tree_hash())
        origins = [r.coin for r in await client.get_coin_records_by_puzzle_hash(
            acs.get_tree_hash(), include_spent_coins=False)]
        ids = [Coin(c.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name() for c in origins]
        owners = [acs, Program.to([2, (1, 1), 1]), Program.to([2, (1, [2, (1, 1), 1]), 1])]
        vaults, custody_keys, custody_types = [], [], []
        if getattr(request,'param',False) is True or getattr(request,'param',False)=='rewards':
            custody_keys = [AugSchemeMPL.key_gen(bytes([61])*32), keys.PrivateKey(bytes([62])*32),
                            AugSchemeMPL.key_gen(bytes([63])*32)]
            custody_types = [1,3,1]
            vault_spends=[]; owners=[]
            vault_origins=origins[8:11] if request.param=='rewards' else origins[5:8]
            vault_ids=ids[8:11] if request.param=='rewards' else ids[5:8]
            for origin,launcher,sk,kind in zip(vault_origins,vault_ids,custody_keys,custody_types):
                pubkey=bytes(sk.get_g1()) if kind==1 else _compressed_pubkey(sk)
                inner=vault_inner(vault_launcher_id=launcher,owner_pubkey=pubkey,auth_type=kind,
                    members_merkle_root=one_leaf_merkle_root(pubkey),pool_launcher_id=b32(9))
                conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
                conditions.append(Program.to([51,acs.get_tree_hash(),int(origin.amount)-1]))
                vault_spends.extend([make_spend(origin,acs,Program.to(conditions)),launch])
                vaults.append(Singleton(inner,launch)); owners.append(sgt_owner(b32(1),launcher))
            assert (await client.push_tx(SpendBundle(vault_spends,G2Element())))[0]==MempoolInclusionStatus.SUCCESS
            await sim.farm_block()
        plan = GenesisIssuancePlan(origins[0].name(), b32(1), ids[1], ids[2], b32(3),
                                  tuple(p.get_tree_hash() for p in owners), b32(88))
        bindings, issue = plan.bindings(), build_initial_issuance(plan)
        old = load_puzzle("generation_extension_v1.clsp").get_tree_hash()
        mint = GenerationMint(bindings.generation,ids[3],ids[2],ids[5],b32(12),b32(9),b32(81),b32(82),
            tuple(bytes(AugSchemeMPL.key_gen(bytes([n])*32).get_g1()) for n in (71,72,73)),b32(83)) if getattr(request,'param',False)=='mint' else None
        governance = Governance(bindings, ids[3], ids[4], mint.launcher_id if mint else b32(9), b32(10), old,kernel_revision=4 if getattr(request,"param",False) in ("batch-stable-resale","batch-mainnet-resale") else 1)
        component = Component(b32(10), ids[2], load_puzzle(governance.kernel_filename).get_tree_hash(), old, 1, 1)
        parameters = GenerationParameters(bindings.generation,ids[3],ids[2],ids[5],b32(11)) if getattr(request,'param',False)=='parameters' else None
        if getattr(request,'param',False) in ('statutes','rewards'):
            from solslot_puzzles.generation_statutes import GenerationStatutes
            from tests.test_sols_swap_v4_driver import RULES
            from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
            parameters=GenerationStatutes(bindings.generation,ids[3],ids[2],ids[5],b32(11),
                pool_id=b32(9),permanent_rules=replace(RULES,sgt_tail_hash=bindings.tail_hash,
                    sols_tail_hash=pool_token_tail_hash(b32(9)),network_id=bindings.generation))
        pool = None
        if getattr(request, 'param', False) in ('pool','pool-reserve'):
            from tests.test_sols_swap_v4_driver import CONFIG, EMPTY_POOL
            from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
            from solslot_puzzles.generation_registry import singleton_struct
            permanent = replace(CONFIG, pool_launcher_id=ids[5], governance_singleton_struct=singleton_struct(ids[2]),
                permanent_rules=replace(CONFIG.permanent_rules, sgt_tail_hash=bindings.tail_hash,
                    sols_tail_hash=pool_token_tail_hash(ids[5]), network_id=bindings.generation))
            pool = GenerationPool(bindings.generation, ids[3], b32(13), permanent, EMPTY_POOL)
            if request.param=='pool-reserve':
                from solslot_puzzles.generation_sols_reserve import reserve_inner
                custody=reserve_inner(generation=bindings.generation,registry_id=ids[3],
                    pool_id=ids[5],component_id=pool.component_id)
                pool=replace(pool,permanent=replace(permanent,reserve_puzzle_hash=custody.get_tree_hash()))
        if getattr(request,'param',False) in ('batch','batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale'):
            from solslot_puzzles.generation_statutes import GenerationStatutes
            from solslot_puzzles.generation_primary_inventory import batch_bindings
            from solslot_puzzles.generation_sols_reserve import reserve_inner
            from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
            from solslot_puzzles.generation_registry import singleton_struct
            from tests.test_sols_swap_v4_driver import CONFIG,EMPTY_POOL,RULES
            parameters=GenerationStatutes(bindings.generation,ids[3],ids[2],ids[5],b32(11),
                pool_id=ids[7],permanent_rules=replace(RULES,sgt_tail_hash=bindings.tail_hash,
                    sols_tail_hash=pool_token_tail_hash(ids[7]),network_id=bindings.generation))
            mint=GenerationMint(bindings.generation,ids[3],ids[2],ids[6],b32(12),ids[7],b32(81),b32(82),
                tuple(bytes(AugSchemeMPL.key_gen(bytes([n])*32).get_g1()) for n in (71,72,73)),b32(83),
                primary_batch_bindings=batch_bindings(generation=bindings.generation,pool_id=ids[7],
                    sgt=bindings,statutes_id=ids[5],treasury=parameters.permanent_rules.protocol_treasury_puzzle_hash,
                    oracle_pubkeys=tuple(bytes(AugSchemeMPL.key_gen(bytes([n])*32).get_g1()) for n in (81,82,83))))
            cash_mode = request.param in ('batch-cash','batch-stable-resale','batch-mainnet-resale')
            restricted = request.param in ('batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale')
            revenue = None
            if restricted:
                from solslot_puzzles.generation_revenue import CompanyRevenue, BackingCustody
                if cash_mode:
                    from solslot_puzzles.generation_available_cash import backing
                    from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
                    from solslot_puzzles.generation_rewards import RewardCustody
                    from solslot_puzzles.zkpassport_bridge_driver import make_bridge_policy_hash
                    val_pub=tuple(bytes(AugSchemeMPL.key_gen(bytes([q])*32).get_g1()) for q in (111,112,113))
                    if request.param in ('batch-stable-resale','batch-mainnet-resale'):
                        parameters=replace(parameters,permanent_rules=replace(parameters.permanent_rules,zkpassport_policy_hash=make_bridge_policy_hash(val_pub,2)))
                    asset = GENESIS_BY_ID_MOD.curry(origins[-1].name()).get_tree_hash()
                revenue = CompanyRevenue(bindings.generation, ids[4]).inner().get_tree_hash()
                parameters = replace(parameters, permanent_rules=replace(parameters.permanent_rules,
                    protocol_treasury_puzzle_hash=(backing(bindings.generation,ids[7],asset) if cash_mode else BackingCustody(bindings.generation).inner()).get_tree_hash()))
                mint = replace(mint, inventory_version=6 if request.param=='batch-mainnet-resale' else 4, treasury_puzzle_hash=revenue, primary_batch_bindings=batch_bindings(
                    generation=bindings.generation, pool_id=ids[7], sgt=bindings, statutes_id=ids[5],
                    treasury=revenue, pool_kernel_version=10 if request.param=='batch-mainnet-resale' else 9 if request.param=='batch-stable-resale' else 4 if cash_mode else 2,
                    oracle_pubkeys=tuple(bytes(AugSchemeMPL.key_gen(bytes([n])*32).get_g1()) for n in (81,82,83))))
            custody=reserve_inner(generation=bindings.generation,registry_id=ids[3],pool_id=ids[7],component_id=b32(13),
                pool_kernel_version=10 if request.param=='batch-mainnet-resale' else 9 if request.param=='batch-stable-resale' else 4 if cash_mode else 2 if restricted else 1)
            launcher=load_puzzle('singleton_launcher_with_did.clsp').curry(singleton_struct(mint.launcher_id))
            permanent=replace(CONFIG,pool_launcher_id=ids[7],governance_singleton_struct=singleton_struct(ids[2]),
                statutes_inner_mod_hash=load_puzzle('generation_statutes_v1.clsp').get_tree_hash(),
                statutes_singleton_struct=singleton_struct(ids[5]),permanent_rules=parameters.permanent_rules,
                reserve_puzzle_hash=custody.get_tree_hash(),deed_launcher_puzzle_hash=launcher.get_tree_hash(),
                vault_v2_mod_hash=load_puzzle('vault_singleton_inner_generation_mainnet_v1.clsp' if request.param=='batch-mainnet-resale' else 'vault_singleton_inner_generation_v1.clsp').get_tree_hash())
            if cash_mode:
                permanent=replace(permanent,sgt_rewards_puzzle_hash=RewardCustody(bindings,ids[5],pool_token_tail_hash(ids[7])).inner().get_tree_hash())
            pool=GenerationPool(bindings.generation,ids[3],b32(13),permanent,EMPTY_POOL,
                company_revenue_puzzle_hash=revenue,
                cash_asset=asset if cash_mode else None,
                cash_rewards=RewardCustody(bindings,ids[5],asset).inner().get_tree_hash() if cash_mode else None,
                module_hash=load_puzzle('generation_reserve_sale_policy_v1.clsp' if request.param in ('batch-stable-resale','batch-mainnet-resale') else 'generation_available_cash_policy_v1.clsp').get_tree_hash() if cash_mode else None)
            governance=replace(governance,mint_id=mint.launcher_id)
        registry = Registry(bindings.generation, ids[3], ids[2], ids[4],
                            (component,parameters.component(),mint.component(),pool.component()) if parameters and mint and pool else (component,parameters.component()) if parameters else (component,mint.component()) if mint
                            else (component,pool.component()) if pool else (component,))
        li = ledger_inner(bindings, issue.holdings, 0)
        inners = [li, governance.inner(), registry.inner(), acs]
        if parameters:inners.append(parameters.inner())
        if mint:inners.append(mint.inner())
        if pool:inners.append(pool.inner())
        spends = [make_spend(origins[0], acs, Program.to([
            [51, issue.eve_coin.puzzle_hash, 1_000_000],
            [51, acs.get_tree_hash(), int(origins[0].amount) - 1_000_000]])), issue.eve_spend]
        objects = []
        for origin, inner in zip(origins[1:], inners):
            conditions, launch = launch_conditions_and_coinsol(origin, inner, [], uint64(1))
            conditions.append(Program.to([51, acs.get_tree_hash(), int(origin.amount) - 1]))
            spends.extend([make_spend(origin, acs, Program.to(conditions)), launch])
            objects.append(Singleton(inner, launch))
        initialization = objects[0].spend(issue.ledger_initialization())
        spends.append(initialization)
        assert await client.push_tx(SpendBundle(spends, G2Element())) == (MempoolInclusionStatus.SUCCESS, None)
        await sim.farm_block()
        objects[0].advance(initialization, li)
        eve_inner = list(Program.from_bytes(bytes(issue.eve_spend.puzzle_reveal)).uncurry()[1].as_iter())[2]
        lineage = LineageProof(issue.eve_coin.parent_coin_info, eve_inner.get_tree_hash(), issue.eve_coin.amount)
        yield dict(issuance_plan=plan,cash_origin=origins[-1],sim=sim, client=client, bindings=bindings, issue=issue, owners=owners,
                   gov=governance, registry=registry, ledger_coin=objects[0], gov_coin=objects[1],
                   registry_coin=objects[2], admin_coin=objects[3], tree=issue.holdings,
                   snapshot=issue.holdings, sequence=0, lineage=lineage, locked={},
                   vaults=vaults,custody_keys=custody_keys,custody_types=custody_types,pending_custody=[],
                   parameters=parameters,parameters_coin=objects[4] if parameters else None,
                   pool=pool,pool_coin=objects[6] if getattr(request,'param',False) in ('batch','batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale') else objects[4] if pool else None,
                   mint=mint,mint_coin=objects[5] if getattr(request,'param',False) in ('batch','batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale') else objects[4] if mint else None,mint_funding=origins[8:33] if getattr(request,'param',False) in ('batch','batch-revenue','batch-cash','batch-stable-resale','batch-mainnet-resale') else origins[6:31] if mint else [])



from tests.test_generation_governance_native import lock_spends,source_holding,push
async def open_vote(c, bill, sponsors=(0,)):
    gov, coin, registry, regcoin = c["gov"], c["gov_coin"], c["registry"], c["registry_coin"]
    proposal = gov.proposal_id(bill, c["tree"])
    c["snapshot"] = c["tree"]
    # Snapshot and mutation are separate, atomic spends of the same lineage.
    # Taking a snapshot cannot itself reserve input coins or trigger a wallet.
    ledger = c["ledger_coin"]
    snapshot_spend = ledger.spend(Program.to([b"SNAPSHOT", [coin.inner.get_tree_hash(), proposal]]))
    snapshot_coin = copy(ledger)
    snapshot_coin.advance(snapshot_spend, ledger.inner)
    cats, update, tree, locked = lock_spends(c, proposal, sponsors, snapshot_coin)
    issued = int(c["sim"].timestamp) - 1
    expires = issued + 86_400
    admin = c["admin_coin"]
    admin_spend = authorize(admin, coin, Program.to([
        b"PUBLICATION_APPROVAL", gov.sgt.generation, proposal, issued, expires]).get_tree_hash())
    reg_spend = regcoin.spend(inner_solution("AUTHORIZE_NEW", regcoin.coin,
        [1, coin.coin.puzzle_hash, proposal, bill]))
    gov_spend = coin.spend(inner_solution("OPEN", coin.coin, [admin.inner.get_tree_hash(), issued, expires,
        regcoin.inner.get_tree_hash(), ledger.inner.get_tree_hash(), c["tree"].root.program(), c["sequence"],
        bill, ballot_witnesses(c["snapshot"], [source_holding(c, i)[0].name() for i in sponsors], gov.closed),259200]))
    opened, clock = gov.opened(coin.coin, bill, c["tree"], c["sequence"], [source_holding(c, i)[0].name() for i in sponsors],voting_seconds=259200)
    await push(c, [admin_spend, reg_spend, gov_spend, snapshot_spend, update, *cats])
    coin.advance(gov_spend, opened.inner())
    admin.advance(admin_spend, admin.inner)
    regcoin.advance(reg_spend, registry.inner())
    c["sequence"] += 1
    ledger.advance(update, ledger_inner(c["bindings"], tree, c["sequence"]))
    c.update(gov=opened, tree=tree, clock=clock)
    c["locked"].update(locked)
    return proposal
