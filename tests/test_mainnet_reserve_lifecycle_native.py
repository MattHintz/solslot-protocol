"""Native Mainnet reserve lifecycles with real synthetic custody and funding.

The existing Mainnet generation fixture uses an ACS administrator to isolate
holder/reserve behavior. Every asset, key and clock here belongs to SpendSim;
no fixture is evidence of a production treasury balance or action admission.
"""
from dataclasses import replace

import pytest
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.cat_wallet.cat_utils import (
    CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats,
)
from chia.wallet.conditions import CreateCoin
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH, calculate_synthetic_secret_key, puzzle_for_pk, solution_for_conditions,
)
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.puzzles.singleton_top_layer_v1_1 import lineage_proof_for_coinsol
from chia.wallet.trading.offer import OFFER_MOD_HASH, Offer
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.funded_redemption_v1 import (
    FundedRedemptionAllocation, FundedRedemptionPlanV1, canonical_redemption_allocations,
)
from solslot_puzzles.generation_available_cash import accounting, backing, prepare_cash_exit
from solslot_puzzles.generation_batch_orders import inspect_buyer_offer
from solslot_puzzles.generation_batch_settlement import build_primary_batch
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_economic_reader import reconstruct_economic_successor
from solslot_puzzles.generation_redemptions import TreasuryInput, fund_redemption, redemption_bill, treasury_inner
from solslot_puzzles.generation_reserve_claim import custody_inner, prepare as prepare_reserve_claim
from solslot_puzzles.generation_reserve_exchange import prepare as prepare_reverse_exchange
from solslot_puzzles.generation_sols_reserve import merge_reserve, reserve_inner
from solslot_puzzles.generation_statutes_settlement import GenerationStatutesSource
from solslot_puzzles.generation_stable_reserve_sale import guarded_swap_witness, prepare_stable_reserve_sale
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.sols_pool_v4 import prepare_deed_to_sols
from solslot_puzzles.sols_swap_v4_driver import SolsSwapOfferError, prepare_unsigned_deed_to_sols_swap
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_cat, puzzle_for_vault_sols_inner
from tests.mainnet_generation_actions_fixture import mainnet_generation
from tests.mainnet_primary_actions_fixture import close_bill, edition_for, prepare, sign_bundle
from tests.mainnet_reserve_sale_fixture import prepare_sale_world, signed
from tests.test_generation_governance_native import push
from tests.test_generation_redemptions_native import pause
from tests.test_generation_registry_native import b32
from tests.test_generation_transactions_native import tip


TESTNET_DOMAIN = bytes.fromhex('37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615')


def sign_with_domain(bundle, keys, domain):
    indexed = {bytes(key.get_g1()): key for key in keys}
    signatures = []
    for spend in bundle.coin_spends:
        conditions = conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, 11_000_000_000)
        for public, message in pkm_pairs_for_conditions_dict(conditions, spend.coin, domain):
            signatures.append(AugSchemeMPL.sign(indexed[bytes(public)], message))
    return SpendBundle(bundle.coin_spends, AugSchemeMPL.aggregate(signatures))


def advance_fixture(value, successor):
    value.coin, value.inner, value.parent = successor.coin, successor.inner, successor.parent


def adopt_settlement(c, settlement):
    c['pool'] = settlement.next_pool
    for name, successor in zip(('pool_coin', 'parameters_coin', 'registry_coin'), settlement.successors, strict=True):
        advance_fixture(c[name], successor)
    if settlement.funding_tip:
        advance_fixture(c['gov_coin'], settlement.funding_tip)


async def unspent(c, coin):
    record = await c['client'].get_coin_record_by_name(coin.name())
    return record is not None and not record.spent


def parent_of(coin, bundle):
    if isinstance(bundle, (tuple, list)):
        return next(spend for native in bundle for spend in native.coin_spends if spend.coin.name() == coin.parent_coin_info)
    return next(spend for spend in bundle.coin_spends if spend.coin.name() == coin.parent_coin_info)


def cat_lineage(coin, bundle):
    parent = parent_of(coin, bundle)
    module, args = Program.from_bytes(bytes(parent.puzzle_reveal)).uncurry()
    assert module == CAT_MOD
    inner = list(args.as_iter())[2]
    return LineageProof(parent.coin.parent_coin_info, inner.get_tree_hash(), parent.coin.amount)


def held(c, receipt, coin, bundle):
    return HeldSmartDeedTip(c['mint'].launcher_id, receipt.record.deed_launcher_id,
        custody_inner(c['pool'].launcher_id, receipt.record.deed_commitment), coin, parent_of(coin, bundle)).validate()


def assert_mainnet(c):
    assert c['pool'].config().pool_puzzle_version == 10
    assert c['mint'].inventory_version == 6
    assert c['gov'].kernel_revision == 4
    assert c['pool'].config().vault_v2_mod_hash.hex() == 'ae8e05a93d270ac44429a1d7e44cfc3c4e5c5a036c9ea33d1766ae81fbfe1a55'
    assert c['pool'].inner().uncurry()[0] == load_puzzle('generation_pool_mainnet_reserve_sale_candidate.clsp')
    assert c['sim'].defaults.AGG_SIG_ME_ADDITIONAL_DATA == DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA


async def two_deed_world(c, *, sols_to_vault=False):
    """Acquire two deeds in separate confirmed batches, retaining real lineage."""
    key = AugSchemeMPL.key_gen(b'B' * 32)
    wallet = puzzle_for_pk(key.get_g1())
    signer = calculate_synthetic_secret_key(key, DEFAULT_HIDDEN_PUZZLE_HASH)
    c['sols_buyer_destination'] = wallet.get_tree_hash()
    z = await prepare_sale_world(c)
    adopt_settlement(c, z['acquired'])
    cfg, acs = c['pool'].config(), Program.to(1)
    item = c['mint'].inventories(edition_for(c))[1]
    origin = next(record.coin for record in await c['client'].get_coin_records_by_puzzle_hash(
        acs.get_tree_hash(), include_spent_coins=False) if record.coin.amount > 303000)
    await push(c, [make_spend(origin, acs, Program.to([[51, wallet.get_tree_hash(), 303000],
        [51, acs.get_tree_hash(), origin.amount - 303000]]))])
    coin = Coin(origin.name(), wallet.get_tree_hash(), uint64(303000))
    sols = cfg.permanent_rules.sols_tail_hash
    drivers = {sols: chia_cat_driver(sols)}
    requests = Offer.notarize_payments({sols: [CreateCoin(wallet.get_tree_hash(), uint64(900900))]}, [coin])
    payment = SpendBundle([make_spend(coin, wallet, solution_for_conditions([[51, OFFER_MOD_HASH, coin.amount],
        [85, int(c['sim'].timestamp) + 250], *[p.to_program() for p in Offer.calculate_announcements(requests, drivers)]]))], G2Element())
    original = Offer(requests, sign_bundle(payment, [signer]), drivers)
    order = inspect_buyer_offer(original, generation=c['pool'].generation, sols_asset=sols,
        sols_driver=drivers[sols], payment_asset=None, destination_inner_hash=wallet.get_tree_hash(), approved_payment_assets=frozenset())
    reserve = next(value for value in z['settled'].additions() if value.amount == 1
        and value.puzzle_hash == z['k']['reserve_coin'].puzzle_hash)
    context = {**z['k'], 'orders': (order,), 'inventory_item': item,
        'inventory_lineage': LineageProof(item.launcher_spend.coin.parent_coin_info, amount=uint64(1)),
        'pool': c['pool'], 'pool_tip': tip(c['pool_coin']), 'statutes_tip': tip(c['parameters_coin']),
        'registry_tip': tip(c['registry_coin']), 'inventory': z['acquired'].receipt.next_inventory,
        'reserve_coin': reserve, 'reserve_lineage': cat_lineage(reserve, z['settled']),
        'governance': c['gov'], 'governance_tip': tip(c['gov_coin'])}
    acquired = build_primary_batch(**context)
    backing_amount = acquired.receipt.deed_to_sols_quote.fresh_sols_mojos_minted
    origin = next(record.coin for record in await c['client'].get_coin_records_by_puzzle_hash(
        acs.get_tree_hash(), include_spent_coins=False) if record.coin.amount > backing_amount)
    fund = make_spend(origin, acs, Program.to([[51, acs.get_tree_hash(), origin.amount - backing_amount]]))
    keys = [signer, *[AugSchemeMPL.key_gen(bytes([n]) * 32) for n in (71, 72, 73, 81, 82, 83)]]
    native = sign_bundle(SpendBundle([*acquired.bundle.coin_spends, fund], G2Element()), keys)
    await z['include'](native)
    adopt_settlement(c, acquired)
    z['history'] = [z['settled'], native]
    z['ctx'].update(pool=c['pool'], pool_tip=tip(c['pool_coin']), inventory=acquired.receipt.next_inventory,
        statutes_tip=tip(c['parameters_coin']), registry_tip=tip(c['registry_coin']),
        governance=c['gov'], governance_tip=tip(c['gov_coin']))
    if sols_to_vault:
        # Ordinary native CAT owner spends consolidate the independently paid
        # SOLS into the existing restricted vault receiver without minting.
        source_hash = construct_cat_puzzle(CAT_MOD, sols, wallet).get_tree_hash()
        records = await c['client'].get_coin_records_by_puzzle_hash(source_hash, include_spent_coins=False)
        sources = tuple(record.coin for record in records)
        assert sum(value.amount for value in sources) == 1801800
        destination = puzzle_for_vault_sols_inner(config=cfg, vault_launcher_id=z['v'].launcher)
        group = [SpendableCAT(value, sols, wallet, solution_for_conditions(
            [[51, destination.get_tree_hash(), 1801800]] if i == 0 else []),
            lineage_proof=cat_lineage(value, z['history'])) for i, value in enumerate(sources)]
        merged = sign_bundle(unsigned_spend_bundle_for_spendable_cats(CAT_MOD, group), [signer])
        await z['include'](merged)
        z['history'].append(merged)
    return z


@pytest.mark.asyncio
@pytest.mark.parametrize('mainnet_generation', ['batch-mainnet-resale'], indirect=True)
@pytest.mark.parametrize('deeds', [1, 2], ids=['cash-only', 'cash-and-deed-nav'])
async def test_mainnet_sols_cash_exit_spends_real_sale_proceeds_and_preserves_custody(mainnet_generation, deeds):
    c = mainnet_generation
    key = AugSchemeMPL.key_gen(b'B' * 32)
    wallet = puzzle_for_pk(key.get_g1())
    signer = calculate_synthetic_secret_key(key, DEFAULT_HIDDEN_PUZZLE_HASH)
    c['sols_buyer_destination'] = wallet.get_tree_hash()
    z = await prepare_sale_world(c) if deeds == 1 else await two_deed_world(c)
    assert_mainnet(c)
    sale = prepare_stable_reserve_sale(**z['ctx'])
    authorization = signed([sale.receive_authorization], [z['key']])
    final = SpendBundle(sale.bundle_for_wallet.coin_spends,
        AugSchemeMPL.aggregate([sale.bundle_for_wallet.aggregated_signature, authorization.aggregated_signature]))
    await z['include'](final)
    sols, asset = c['pool'].permanent.permanent_rules.sols_tail_hash, c['pool'].cash_asset
    protected = backing(c['pool'].generation, c['pool'].launcher_id, asset)
    cash = next(coin for coin in final.additions() if coin.amount == sale.amounts[0]
        and coin.puzzle_hash == construct_cat_puzzle(CAT_MOD, asset, protected).get_tree_hash())
    payment = next(coin for coin in z['settled'].additions() if coin.amount == 300300 * deeds
        and coin.puzzle_hash == construct_cat_puzzle(CAT_MOD, sols, wallet).get_tree_hash())
    assert await unspent(c, cash) and await unspent(c, payment)
    tender_amount = 300300 * deeds
    gross, parts = accounting(assets=sale.next_pool.economics.economics.treasury_assets_micro_usd,
        total=sale.next_pool.economics.economics.total_sols_mojos,
        reserve=sale.next_pool.economics.economics.reserve_sols_mojos, tender=tender_amount, cash=int(cash.amount),
        nav=sale.next_pool.economics.economics.inventory_nav_micro_usd, count=deeds - 1)
    assert gross == 1000000 * deeds and parts == tuple(value * deeds for value in (990000, 3000, 7000))
    requested = Offer.notarize_payments({asset: [CreateCoin(wallet.get_tree_hash(), uint64(parts[0]),
        [wallet.get_tree_hash()])]}, [payment])
    drivers = {token: chia_cat_driver(token) for token in (sols, asset)}
    conditions = [[51, OFFER_MOD_HASH, tender_amount], [85, int(c['sim'].timestamp) + 300],
        *[item.to_program() for item in Offer.calculate_announcements(requested, drivers)]]
    if payment.amount > tender_amount:
        conditions.append([51, wallet.get_tree_hash(), payment.amount - tender_amount])
    tender = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [SpendableCAT(payment, sols, wallet,
        solution_for_conditions(conditions), lineage_proof=cat_lineage(payment, z['settled']))])
    original = Offer(requested, sign_bundle(tender, [signer]), drivers)
    # The sale advanced registry and statutes in the same transaction.
    registry_spend = next(s for s in final.coin_spends if s.coin == z['ctx']['registry_tip'].coin)
    registry_tip = z['ctx']['registry_tip'].advanced(registry_spend, z['ctx']['registry_tip'].inner)
    kwargs = dict(pool=sale.pool_tip, registry_tip=registry_tip, cash=cash,
        cash_lineage=cat_lineage(cash, final), original=original, expires=int(c['sim'].timestamp) + 250,
        policy=sale.next_pool.config().policy())
    exit = prepare_cash_exit(**kwargs)
    assert exit.gross == gross and exit.amounts == parts
    assert (await c['client'].push_tx(sign_with_domain(exit.bundle, [signer], TESTNET_DOMAIN)))[0] != Status.SUCCESS
    without_registry = SpendBundle([s for s in exit.bundle.coin_spends if s.coin != registry_tip.coin], exit.bundle.aggregated_signature)
    assert (await c['client'].push_tx(without_registry))[0] != Status.SUCCESS
    with pytest.raises(ValueError, match='Quoted amount'):
        prepare_cash_exit(**{**kwargs, 'original': Offer({asset: [replace(requested[asset][0], amount=uint64(parts[0] + 1))]},
            original._bundle, original.driver_dict)})
    assert await c['client'].push_tx(exit.bundle) == (Status.SUCCESS, None)
    await c['sim'].farm_block()
    assert not await unspent(c, cash) and not await unspent(c, payment)
    assert await unspent(c, exit.next_pool.coin) and await unspent(c, exit.next_registry.coin)
    for amount, destination in zip(parts, (wallet.get_tree_hash(), sale.destinations[2], sale.destinations[1]), strict=True):
        from chia.wallet.util.curry_and_treehash import curry_and_treehash, calculate_hash_of_quoted_mod_hash, shatree_atom
        full_hash = curry_and_treehash(calculate_hash_of_quoted_mod_hash(CAT_MOD.get_tree_hash()),
            shatree_atom(CAT_MOD.get_tree_hash()), shatree_atom(asset), destination)
        payout = next(coin for coin in exit.bundle.additions() if coin.amount == amount and coin.puzzle_hash == full_hash)
        assert await unspent(c, payout)
    change = next(coin for coin in exit.bundle.additions() if coin.puzzle_hash == cash.puzzle_hash and coin.amount == cash.amount - gross)
    assert await unspent(c, change)
    replay = reconstruct_economic_successor(exit.next_pool.parent, sale.next_pool)
    assert replay.action == 'SOLS_FOR_AVAILABLE_CASH'
    assert replay.after.inner() == exit.next_pool.inner
    assert replay.after.economics.economics.reserve_sols_mojos == tender_amount + 1
    assert replay.after.economics.economics.deed_count == deeds - 1
    assert replay.after.economics.inventory_root == sale.next_pool.economics.inventory_root
    assert (await c['client'].push_tx(exit.bundle))[0] != Status.SUCCESS


async def issue_treasury(c, amount):
    origin, acs, asset = c['cash_origin'], Program.to(1), c['pool'].cash_asset
    tail = GENESIS_BY_ID_MOD.curry(origin.name())
    assert tail.get_tree_hash() == asset
    treasury = treasury_inner(c['gov'], asset, c['pool'].config().deed_launcher_puzzle_hash)
    eve = Coin(origin.name(), construct_cat_puzzle(CAT_MOD, asset, acs).get_tree_hash(), uint64(amount))
    issue = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [SpendableCAT(eve, asset, acs,
        Program.to([[51, treasury.get_tree_hash(), amount], [51, [], -113, tail, []]]), limitations_program_reveal=tail)])
    await push(c, [make_spend(origin, acs, Program.to([[51, eve.puzzle_hash, amount],
        [51, acs.get_tree_hash(), origin.amount - amount]])), *issue.coin_spends])
    coin = Coin(eve.name(), construct_cat_puzzle(CAT_MOD, asset, treasury).get_tree_hash(), uint64(amount))
    return TreasuryInput(coin, issue.coin_spends[0])


@pytest.mark.asyncio
@pytest.mark.parametrize('mainnet_generation', ['batch-mainnet-resale'], indirect=True)
async def test_mainnet_funded_reserve_collection_pays_exact_custodies_under_full_pause(mainnet_generation):
    c = mainnet_generation
    initial = c["gov"]
    source = await issue_treasury(c, 75000000)
    settlement, native, _, _, _, _ = await prepare(c, True)
    assert await c['client'].push_tx(native) == (Status.SUCCESS, None)
    await c['sim'].farm_block()
    adopt_settlement(c, settlement)
    assert_mainnet(c)
    edition = edition_for(c)
    items = c['mint'].inventories(edition)
    allocations = canonical_redemption_allocations(tuple(FundedRedemptionAllocation(
        item.terms.deed_launcher_id, deed_metadata_commitment(item.terms.deed_launcher_id,
            row.sealed_par_mojos, edition.asset_class, edition.property_id, edition.collection, row.share_ppm),
        row.share_ppm, 3000000) for item, row in zip(items, edition.rows, strict=True)))
    plan = FundedRedemptionPlanV1(edition.collection, b32(222), c['pool'].cash_asset, 75000000, allocations)
    deed = held(c, settlement.receipt, settlement.backing_coin, native)
    allocation = next(row for row in allocations if row.deed_launcher_id == deed.launcher_id)
    bill = redemption_bill(c['gov'], source, plan, deed.launcher_puzzle.get_tree_hash())
    proposal = await close_bill(c, bill)
    funding = fund_redemption(c['gov'], tip(c['gov_coin']), c['registry'], tip(c['registry_coin']),
        proposal, source, plan, deed.launcher_puzzle.get_tree_hash())
    await push(c, list(funding.operation.spends))
    c['gov'] = funding.governance
    advance_fixture(c['gov_coin'], funding.operation.successors[0])
    advance_fixture(c['registry_coin'], funding.operation.successors[1])
    assert c['gov'].funded_key(edition.collection) in c['gov'].closed.keys
    with pytest.raises(ValueError, match='funded collection'):
        guarded_swap_witness(pool=c['pool'], pool_tip=tip(c['pool_coin']), collection_id=edition.collection,
            operation=b32(223), governance=c['gov'], governance_tip=tip(c['gov_coin']))
    await pause(c, 31)
    assert int(c['sim'].timestamp) > c['collections'][0].valid_until
    leaf = funding.funded.leaf_coins[allocations.index(allocation)]
    claim = prepare_reserve_claim(pool=tip(c['pool_coin']), deed=deed,
        inventory=[settlement.receipt.record.as_program_value()], governance=c['gov'],
        treasury_coin=source.coin, funding_coin=leaf, funding_lineage=funding.funded.leaf_lineage_proof,
        plan=plan, allocation=allocation)
    from solslot_puzzles.generation_reserve_funding_reader import (
        ConfirmedOwnerFunding, ConfirmedReserveFunding, prepare_next_reserve_retirement,
    )
    args = dict(chain=c['client'], initial=initial, governance=c['gov'], governance_tip=tip(c['gov_coin']),
                pool=c['pool'], pool_tip=tip(c['pool_coin']), inventory=[settlement.receipt.record])
    assert await prepare_next_reserve_retirement(**args, collection_id=b32(231)) is None
    recovered = await prepare_next_reserve_retirement(**args, collection_id=edition.collection)
    assert recovered.bundle == claim.bundle
    facts = (args['governance_tip'].coin.name(), 1, plan, allocation, source, leaf)
    assert ConfirmedOwnerFunding(*facts).protected_amount == 3000000
    assert ConfirmedReserveFunding(*facts).protected_amount == 2970000
    assert claim.amounts == (2970000, 9000, 21000)
    assert c['registry'].pause_mask == 31
    assert c['registry_coin'].coin not in [spend.coin for spend in claim.bundle.coin_spends]
    missing_leaf = SpendBundle([spend for spend in claim.bundle.coin_spends if spend.coin != leaf], G2Element())
    assert (await c['client'].push_tx(missing_leaf))[0] != Status.SUCCESS
    assert await c['client'].push_tx(claim.bundle) == (Status.SUCCESS, None)
    await c['sim'].farm_block()
    with pytest.raises(ValueError, match='pool has changed'):
        await prepare_next_reserve_retirement(**args, collection_id=edition.collection)
    assert not await unspent(c, deed.coin) and not await unspent(c, leaf)
    assert await unspent(c, claim.next_pool.coin)
    from chia.wallet.util.curry_and_treehash import curry_and_treehash, calculate_hash_of_quoted_mod_hash, shatree_atom
    for amount, destination in zip(claim.amounts, claim.destinations, strict=True):
        full_hash = curry_and_treehash(calculate_hash_of_quoted_mod_hash(CAT_MOD.get_tree_hash()),
            shatree_atom(CAT_MOD.get_tree_hash()), shatree_atom(plan.payment_asset_id), destination)
        payout = next(coin for coin in claim.bundle.additions() if coin.amount == amount and coin.puzzle_hash == full_hash)
        assert await unspent(c, payout)
    replay = reconstruct_economic_successor(claim.next_pool.parent, c['pool'])
    assert replay.action == 'CLAIM_FUNDED_RESERVE' and replay.after.inner() == claim.next_pool.inner
    assert replay.after.economics.economics.deed_count == 0
    assert replay.after.economics.economics.inventory_nav_micro_usd == 0
    assert replay.after.economics.economics.treasury_assets_micro_usd == 2970000000
    assert sum(coin.amount for coin in funding.funded.leaf_coins) == plan.total_payment_amount
    assert all([await unspent(c, coin) for coin in funding.funded.leaf_coins if coin != leaf])
    assert (await c['client'].push_tx(claim.bundle))[0] != Status.SUCCESS


@pytest.mark.asyncio
@pytest.mark.parametrize('mainnet_generation', ['batch-mainnet-resale'], indirect=True)
async def test_mainnet_sols_smartdeed_round_trip_uses_real_vault_and_consolidated_reserve(mainnet_generation):
    c = mainnet_generation
    z = await two_deed_world(c, sols_to_vault=True)
    assert_mainnet(c)
    vault, key = z['v'], z['key']
    cfg = c['pool'].config()
    payment_hash = puzzle_for_vault_sols_cat(config=cfg, vault_launcher_id=vault.launcher).get_tree_hash()
    payment = next(coin for native in z['history'] for coin in native.additions() if coin.amount == 1801800 and coin.puzzle_hash == payment_hash)
    assert await unspent(c, payment)
    edition = edition_for(c)
    minted = c['mint'].inventories(edition)[0]
    reverse = prepare_reverse_exchange(pool=c['pool'], pool_tip=tip(c['pool_coin']),
        statutes=c['parameters'], statutes_tip=tip(c['parameters_coin']), registry=c['registry'],
        registry_tip=tip(c['registry_coin']), collections=c['collections'], inventory=z['ctx']['inventory'],
        deed=z['deed'], edition=edition, minted=minted, offset=0, vault_tip=tip(vault),
        owner_key=bytes(key.get_g1()), payment_coin=payment, payment_parent=parent_of(payment, z['history']),
        now=int(c['sim'].timestamp), expires=int(c['sim'].timestamp) + 200,
        governance=c['gov'], governance_tip=tip(c['gov_coin']))
    candidate = SpendBundle(list(reverse.candidate.coin_spends), G2Element())
    signed_reverse = sign_bundle(candidate, [key])
    assert (await c['client'].push_tx(sign_with_domain(candidate, [key], TESTNET_DOMAIN)))[0] != Status.SUCCESS
    without_witness = SpendBundle([spend for spend in signed_reverse.coin_spends
        if spend.coin != c['gov_coin'].coin], signed_reverse.aggregated_signature)
    assert (await c['client'].push_tx(without_witness))[0] != Status.SUCCESS
    assert await c['client'].push_tx(signed_reverse) == (Status.SUCCESS, None)
    await c['sim'].farm_block()
    assert await unspent(c, reverse.delivered.coin)
    assert reverse.change is not None and await unspent(c, reverse.change)
    assert all([await unspent(c, coin) for coin in reverse.credit])
    assert not await unspent(c, payment)
    next_pool = c['pool'].with_economics(reverse.receipt.next_state)
    for name, inner in (('pool_coin', next_pool.inner()), ('parameters_coin', c['parameters'].inner()),
                        ('registry_coin', c['registry'].inner()), ('gov_coin', c['gov'].inner())):
        value = c[name]
        spend = next(spend for spend in signed_reverse.coin_spends if spend.coin == value.coin)
        value.advance(spend, inner)
    vault_spend = next(spend for spend in signed_reverse.coin_spends if spend.coin == vault.coin)
    vault.advance(vault_spend, vault.inner)
    c['pool'] = next_pool
    assert next_pool.economics.economics.deed_count == 1

    # The principal is a second same-custody CAT coin. Consolidation needs no
    # signing key and must preserve both that principal and the one-mojo anchor.
    custody = reserve_inner(generation=c['pool'].generation, registry_id=c['pool'].registry_id,
        pool_id=c['pool'].launcher_id, component_id=c['pool'].component_id, pool_kernel_version=10)
    reserve_hash = construct_cat_puzzle(CAT_MOD, cfg.permanent_rules.sols_tail_hash, custody).get_tree_hash()
    records = await c['client'].get_coin_records_by_puzzle_hash(reserve_hash, include_spent_coins=False)
    reserves = tuple(record.coin for record in records)
    assert len(reserves) == 2 and sum(coin.amount for coin in reserves) == next_pool.economics.economics.reserve_sols_mojos
    lineages = tuple(cat_lineage(coin, signed_reverse if coin.parent_coin_info in
        {spend.coin.name() for spend in signed_reverse.coin_spends} else z['history']) for coin in reserves)
    merged, lineage, spends, _ = merge_reserve(config=next_pool.config(), coins=reserves, lineages=lineages)
    assert (await c['client'].push_tx(SpendBundle(list(spends[:-1]), G2Element())))[0] != Status.SUCCESS
    await push(c, list(spends))
    assert await unspent(c, merged) and merged.amount == next_pool.economics.economics.reserve_sols_mojos

    # Return the delivered deed through the unchanged SmartDeed and vault
    # programs. The reserve already covers the full payout; no fresh SOLS or
    # funding input is required in this round trip.
    delivered = reverse.delivered
    ephemeral = Coin(delivered.coin.name(), delivered.full(minted.smart_deed).get_tree_hash(), uint64(1))
    returned = Coin(ephemeral.name(), delivered.full(custody_inner(c['pool'].launcher_id,
        reverse.receipt.record.deed_commitment)).get_tree_hash(), uint64(1))
    payout_inner = puzzle_for_vault_sols_inner(config=cfg, vault_launcher_id=vault.launcher)
    col = c['collections'][0]
    receipt = prepare_deed_to_sols(pool_coin_id=c['pool_coin'].coin.name(), state=next_pool.economics,
        inventory=reverse.receipt.next_inventory, deed_launcher_id=delivered.launcher_id,
        custody_coin_id=returned.name(), deed_commitment=reverse.receipt.record.deed_commitment,
        collection=col, share_ppm=edition.rows[0].share_ppm, parameters=c['parameters'].economic_parameters(),
        statutes_state=c['parameters'].economic_view(), pause=None, vault_launcher_id=vault.launcher,
        vault_coin_id=vault.coin.name(), seller_sols_puzzle_hash=payout_inner.get_tree_hash(),
        quote_expires_at=int(c['sim'].timestamp) + 150)
    witness = guarded_swap_witness(pool=next_pool, pool_tip=tip(c['pool_coin']), collection_id=col.collection_id,
        operation=receipt.operation_hash, governance=c['gov'], governance_tip=tip(c['gov_coin']))
    return_kwargs = dict(receipt=receipt, config=next_pool.config(),
        parameters=c['parameters'].economic_parameters(), collection=col, pause=None,
        statutes_state=c['parameters'].economic_view(), statutes_coin=c['parameters_coin'].coin,
        statutes_launcher_id=c['parameters'].launcher_id, statutes_lineage_proof=lineage_proof_for_coinsol(c['parameters_coin'].parent),
        collections=c['collections'], pauses=(), vault_coin=vault.coin, vault_launcher_id=vault.launcher,
        vault_lineage_proof=lineage_proof_for_coinsol(vault.parent), vault_owner_pubkey=bytes(key.get_g1()),
        vault_auth_type=1, vault_members_merkle_root=Program.to(bytes(key.get_g1())).get_tree_hash(),
        identity_attest_root=z['identity_root'], zkpassport_bridge_policy_hash=cfg.permanent_rules.zkpassport_policy_hash,
        pool_coin=c['pool_coin'].coin, pool_lineage_proof=lineage_proof_for_coinsol(c['pool_coin'].parent),
        p2_vault_deed_coin=delivered.coin, p2_vault_deed_lineage_proof=lineage_proof_for_coinsol(delivered.parent),
        smart_deed_inner=minted.smart_deed, par_value=edition.rows[0].sealed_par_mojos,
        asset_class=edition.asset_class, property_id=edition.property_id, reserve_cat_coin=merged,
        reserve_cat_lineage_proof=lineage, reserve_inner_puzzle=custody, quote_expires_at=receipt.quote_expires_at,
        statutes_source=GenerationStatutesSource(c['parameters'], c['registry'], tip(c['registry_coin'])))
    with pytest.raises(SolsSwapOfferError, match='Current collection funding witness required'):
        prepare_unsigned_deed_to_sols_swap(**return_kwargs)
    evidence = prepare_unsigned_deed_to_sols_swap(**return_kwargs, funding_witness=witness)
    assert receipt.deed_to_sols_quote.fresh_sols_mojos_minted == 0
    returning = sign_bundle(SpendBundle(list(evidence.coin_spends), G2Element()), [key])
    assert (await c['client'].push_tx(sign_with_domain(returning, [key], TESTNET_DOMAIN)))[0] != Status.SUCCESS
    without_witness = SpendBundle([spend for spend in returning.coin_spends
        if spend.coin != c['gov_coin'].coin], returning.aggregated_signature)
    assert (await c['client'].push_tx(without_witness))[0] != Status.SUCCESS
    assert await c['client'].push_tx(returning) == (Status.SUCCESS, None)
    await c['sim'].farm_block()
    assert await unspent(c, returned) and not await unspent(c, delivered.coin)
    payout = next(coin for coin in returning.additions() if coin.amount == receipt.deed_to_sols_quote.seller_sols_mojos
        and coin.puzzle_hash == payment_hash)
    assert await unspent(c, payout)
    anchor = next(coin for coin in returning.additions() if coin.puzzle_hash == reserve_hash and coin.amount == 1)
    assert await unspent(c, anchor)
    pool_spend = next(spend for spend in returning.coin_spends if spend.coin == c['pool_coin'].coin)
    replay = reconstruct_economic_successor(pool_spend, next_pool)
    assert replay.action == 'DEED_TO_SOLS' and replay.after.economics == receipt.next_state
    assert replay.after.economics.economics.deed_count == 2
    assert replay.after.economics.economics.total_sols_mojos == next_pool.economics.economics.total_sols_mojos


@pytest.mark.asyncio
@pytest.mark.parametrize('mainnet_generation', ['batch-mainnet-resale'], indirect=True)
async def test_mainnet_atomic_multi_deed_batch_hits_current_node_fast_forward_boundary(mainnet_generation):
    """Do not advertise an atomic multi-deed batch that the pinned node rejects.

Its CLVM and signatures are valid, but two same-state authority transitions
resolve to one effective fast-forward tip in Chia 2.7.4. Separate confirmed
single-deed batches are exercised by the exchange and mixed-cash tests.
"""
    from collections import Counter
    from chia.full_node.eligible_coin_spends import can_fast_forward_singleton
    from chia.util.errors import Err
    from chia_rs import ELIGIBLE_FOR_FF, supports_fast_forward

    c = mainnet_generation
    settlement, native, _, _, _, _ = await prepare(c, True, deeds=2)
    assert_mainnet(c)
    assert len(settlement.receipts) == 2 and len(settlement.batch.orders) == 1
    manager = c['sim'].mempool_manager
    conditions = await manager.pre_validate_spendbundle(native, native.name())
    spends = {spend.coin.name(): spend for spend in native.coin_spends}
    effective = []
    for row in conditions.spends:
        coin_id = row.coin_id
        if row.flags & ELIGIBLE_FOR_FF and supports_fast_forward(spends[coin_id]):
            latest = await manager.get_unspent_lineage_info_for_puzzle_hash(row.puzzle_hash)
            if latest is not None and can_fast_forward_singleton(unspent_lineage_info=latest, coin=spends[coin_id].coin):
                coin_id = latest.coin_id
        effective.append(coin_id)
    repeated = {coin_id for coin_id, count in Counter(effective).items() if count > 1}
    result = await c['client'].push_tx(native)
    assert repeated == {c['parameters_coin'].coin.name()}
    assert result == (Status.FAILED, Err.INVALID_SPEND_BUNDLE)
    assert await unspent(c, c['pool_coin'].coin)
    assert all([await unspent(c, order.offer().coin_spends()[0].coin) for order in settlement.batch.orders])
