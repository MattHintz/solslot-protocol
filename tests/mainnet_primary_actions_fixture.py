"""Mainnet native issuance, governed valuation and primary-to-reserve fixture.

Uses the exact existing settlement algorithm with version6 Mainnet issuance,
Mainnet oracle signatures and pool10/governance4. All values and keys are synthetic.
"""
from dataclasses import replace

import pytest
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.conditions import CreateCoin
from chia.wallet.trading.offer import Offer, OFFER_MOD_HASH
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    puzzle_for_pk, solution_for_conditions, calculate_synthetic_secret_key, DEFAULT_HIDDEN_PUZZLE_HASH)
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.util.compute_additions import compute_additions
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles.generation_batch_orders import inspect_buyer_offer
from solslot_puzzles.generation_batch_settlement import build_primary_batch, build_primary_batches, XCH_ORACLE_ASSET
from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
from solslot_puzzles.generation_transactions import apply_statutes
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute, OracleRound, BridgeRoute
from tests.test_generation_governance_native import push, unlock_all
from tests.mainnet_generation_actions_fixture import open_vote
from tests.test_generation_governance_native import anchor,vote,finalize
from solslot_puzzles.generation_mint import MainnetMintEdition,MintRow,MintValuationWitness
from solslot_puzzles.generation_transactions import mint_collection
from tests.test_generation_transactions_native import tip, apply
from tests.test_generation_sols_genesis_native import prepare_signed_sols_seed
from tests.test_generation_registry_native import b32


def sign_bundle(bundle, keys):
    indexed = {bytes(k.get_g1()): k for k in keys}
    signatures = []
    for spend in bundle.coin_spends:
        cd = conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, 11_000_000_000)
        for public, message in pkm_pairs_for_conditions_dict(cd, spend.coin, DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA):
            signatures.append(AugSchemeMPL.sign(indexed[bytes(public)], message))
    return SpendBundle(bundle.coin_spends, AugSchemeMPL.aggregate(signatures))


async def close_bill(c,bill):
    proposal=await open_vote(c,bill)
    await anchor(c);await vote(c,[1])
    c['sim'].pass_time(uint64(259201));await c['sim'].farm_block()
    await finalize(c)
    return proposal


async def approve(c,edition):
    return await close_bill(c,edition.bill())


async def publish(c, kind, record):
    s = c['parameters']; bill, _, _ = s.record_change(kind, (), record)
    proposal = await close_bill(c, bill)
    operation, gov, after, records = apply_statutes(c['gov'], tip(c['gov_coin']), c['registry'],
        tip(c['registry_coin']), s, tip(c['parameters_coin']), proposal, kind, (), record)
    await apply(c, operation); c.update(gov=gov, parameters=after)
    await unlock_all(c, proposal)
    return records


def edition_for(c):
    return MainnetMintEdition(c['bindings'].generation,b32(101),b32(102),b32(103),b32(104),b32(105),100,1,b'US-IL',
        tuple(MintRow(coin.name(),40000,300000,1_500_000_000_000_000) for coin in c['mint_funding']),c['valuation'])


async def prepare(c, native, deeds=1, wanted_offset=0):
    acs = Program.to(1)
    now=int(c['sim'].timestamp)
    valuation=CollectionStatute(b32(101),75_000_000_000,75_000_000_000,1,now+7*86400,now+8*86400,1)
    collections=await publish(c,'COLLECTION',valuation)
    c['valuation'],c['collections']=valuation,collections
    edition=edition_for(c);proposal=await approve(c,edition)
    mint=c['mint'];inventories=mint.inventories(edition)
    funding=tuple(make_spend(origin,acs,Program.to([[51,item.launcher_spend.coin.puzzle_hash,1],
        [51,acs.get_tree_hash(),int(origin.amount)-1]])) for origin,item in zip(c['mint_funding'],inventories))
    op,gov,after,inventories=mint_collection(c['gov'],tip(c['gov_coin']),c['registry'],tip(c['registry_coin']),
        mint,tip(c['mint_coin']),proposal,edition,funding,
        valuation=MintValuationWitness(c['parameters'],collections),statutes_tip=tip(c['parameters_coin']))
    await apply(c,op);c['gov']=gov
    await unlock_all(c,proposal)
    c['sim'].pass_time(uint64(valuation.valid_after-int(c['sim'].timestamp)+1));await c['sim'].farm_block()
    seed_op,pool,seed,_,_=await prepare_signed_sols_seed(c)
    assert await c['client'].push_tx(seed_op.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c['sim'].farm_block();c['pool_coin'].advance(seed_op.spends[1],pool.inner());c['pool']=pool
    # Real BLS buyer spends, including the CAT owner signature. No fake
    # requested-payment metadata or assumed successful wallet signature.
    key = AugSchemeMPL.key_gen(b'B' * 32); wallet = puzzle_for_pk(key.get_g1())
    synthetic = calculate_synthetic_secret_key(key, DEFAULT_HIDDEN_PUZZLE_HASH)
    origin = (await c['client'].get_coin_records_by_puzzle_hash(acs.get_tree_hash(), include_spent_coins=False))[0].coin
    amounts = (101000, 202000) if deeds==1 else (303000*deeds,)
    parent_spends = {}; coins = []; lineages = []
    if native:
        fund = make_spend(origin, acs, Program.to([[51, wallet.get_tree_hash(), a] for a in amounts]
            + [[51, acs.get_tree_hash(), int(origin.amount) - sum(amounts)]]))
        await push(c, [fund]); asset = None
        coins = [Coin(origin.name(), wallet.get_tree_hash(), uint64(a)) for a in amounts]
    else:
        tail = GENESIS_BY_ID_MOD.curry(origin.name()); asset = tail.get_tree_hash()
        eve = Coin(origin.name(), construct_cat_puzzle(CAT_MOD, asset, acs).get_tree_hash(), uint64(sum(amounts)))
        parent = make_spend(origin, acs, Program.to([[51, eve.puzzle_hash, int(eve.amount)],
            [51, acs.get_tree_hash(), int(origin.amount) - int(eve.amount)]]))
        issued = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [SpendableCAT(eve, asset, acs,
            Program.to([[51, wallet.get_tree_hash(), a] for a in amounts] + [[51, [], -113, tail, []]]),
            limitations_program_reveal=tail)])
        await push(c, [parent, *issued.coin_spends])
        coins = [Coin(eve.name(), construct_cat_puzzle(CAT_MOD, asset, wallet).get_tree_hash(), uint64(a)) for a in amounts]
        lineages = [LineageProof(eve.parent_coin_info, acs.get_tree_hash(), eve.amount)] * len(coins)
    routes = ()
    if asset:
        routes = await publish(c, 'ROUTE', BridgeRoute(b32(149), pool.generation, pool.generation, asset, asset, 2, 1))
    # Reuse the real H-system signature domain with two synthetic independent
    # source observations/operators. No future governance-price commitment.
    from solslot_puzzles.payment_artifacts_v2 import (OracleObservationV1,build_oracle_round,
        oracle_operator_set_root,oracle_round_signature_message)
    from solslot_puzzles.generation_primary_price import SignedPrimaryPrice
    observed=int(c['sim'].timestamp)
    price_keys=[AugSchemeMPL.key_gen(bytes([n])*32) for n in (81,82,83)]
    price_round=build_oracle_round(network='mainnet',sequence=1,asset_id=bytes32.zeros if native else asset,
        asset_decimals=12 if native else 2,operator_set_root=oracle_operator_set_root([bytes(k.get_g1()) for k in price_keys]),
        observations=tuple(OracleObservationV1(b32(n),bytes32.zeros if native else asset,12 if native else 2,
            10**12 if native else 100,observed,observed+600,b32(n+2)) for n in (145,146)))
    signed_price=SignedPrimaryPrice(price_round,tuple((i,bytes(AugSchemeMPL.sign(price_keys[i],
        oracle_round_signature_message(price_round.round_hash)))) for i in (0,1)))
    oracles=()
    sols = pool.permanent.permanent_rules.sols_tail_hash
    driver = chia_cat_driver(sols); orders = []
    for i, (coin, amount, wanted) in enumerate(zip(coins, amounts, (300300, 600600) if deeds==1 else (900900*deeds-wanted_offset,))):
        destination = c.get('sols_buyer_destination',b32(160+i))
        requested = Offer.notarize_payments({sols: [CreateCoin(destination, uint64(wanted))]}, [coin])
        drivers = {sols: driver} | ({asset: chia_cat_driver(asset)} if asset else {})
        conditions = [[51, OFFER_MOD_HASH, amount],
            *[v.to_program() for v in Offer.calculate_announcements(requested, drivers)], [85, observed + 400]]
        if asset:
            bundle = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [SpendableCAT(coin, asset, wallet,
                solution_for_conditions(conditions), lineage_proof=lineages[i])])
        else: bundle = SpendBundle([make_spend(coin, wallet, solution_for_conditions(conditions))], G2Element())
        signed = sign_bundle(bundle, [synthetic])
        offer = Offer(requested, WalletSpendBundle(signed.coin_spends, signed.aggregated_signature), drivers)
        orders.append(inspect_buyer_offer(offer, generation=pool.generation, sols_asset=sols, sols_driver=driver,
            payment_asset=asset, destination_inner_hash=destination, approved_payment_assets=frozenset([asset] if asset else [])))
    # Lineage is the actual governed DID launcher, not an invented NFT source.
    item = inventories[0]
    kwargs = dict(orders=orders, inventory_item=item,
        inventory_lineage=LineageProof(item.launcher_spend.coin.parent_coin_info, amount=uint64(1)),
        pool=pool, pool_tip=tip(c['pool_coin']), statutes=c['parameters'], statutes_tip=tip(c['parameters_coin']),
        registry=c['registry'], registry_tip=tip(c['registry_coin']), sgt_bindings=c['bindings'],
        collections=collections, oracles=oracles, routes=routes, inventory=(), reserve_coin=seed.reserve,
        signed_price=signed_price, reserve_lineage=LineageProof(seed.eve.parent_coin_info,
            seed.inner.get_tree_hash(),seed.eve.amount), decimals=12 if native else 2, expires_at=observed + 300)
    if pool.config().pool_puzzle_version in (9,10):kwargs.update(governance=c["gov"],governance_tip=tip(c["gov_coin"]))
    if deeds==1:
        settlement = build_primary_batch(**kwargs)
    else:
        contexts=dict(kwargs);contexts.pop('inventory_item');contexts.pop('inventory_lineage')
        settlement=build_primary_batches(inventory_items=inventories[:deeds],
            inventory_lineages=(kwargs['inventory_lineage'],)+tuple(LineageProof(
                v.launcher_spend.coin.parent_coin_info,amount=uint64(1)) for v in inventories[1:deeds]),**contexts)
    # Fresh Sols issuance has exactly matching XCH backing, paid from a real
    # simulator input; it cannot steal a fee recipient's promised payment.
    origin = (await c['client'].get_coin_records_by_puzzle_hash(acs.get_tree_hash(), include_spent_coins=False))[0].coin
    backing = sum(r.deed_to_sols_quote.fresh_sols_mojos_minted for r in settlement.receipts)
    fund = make_spend(origin, acs, Program.to([[51, acs.get_tree_hash(), int(origin.amount) - backing]]))
    validator_keys = [AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (71, 72, 73)]
    final = sign_bundle(SpendBundle([*settlement.bundle.coin_spends, fund], G2Element()), [synthetic, *validator_keys,*price_keys])
    return settlement, final, kwargs, coins, key, synthetic
