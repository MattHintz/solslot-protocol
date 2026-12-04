"""Make a real signed Chia Offer and fund its maker's XCH inputs in a private SpendSim."""
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.util.hash import std_hash
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.conditions import CreateCoin
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import solution_for_conditions
from chia.wallet.trading.offer import Offer, OFFER_MOD_HASH
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_ints import uint64
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from tests.test_generation_primary_batch_native import sign_bundle


async def fund_xch_inputs(p, amounts=(5000, 3000)):
    acs = Program.to(1)
    acs_ph = acs.get_tree_hash()
    await p['sim'].farm_block(acs_ph)
    rows = await p['cl'].get_coin_records_by_puzzle_hash(acs_ph, include_spent_coins=False)
    origin = next(r.coin for r in rows if r.coin.amount > sum(amounts))
    ph = p['holder']['wallet'].get_tree_hash()
    outs = [[51, ph, n] for n in amounts]
    outs.append([51, acs_ph, origin.amount-sum(amounts)])
    await p['included'](SpendBundle([make_spend(origin, acs, Program.to(outs))], G2Element()))
    return tuple(Coin(origin.name(), ph, uint64(n)) for n in amounts)


def signed_fee_offer(holder, coin, asset, net, deadline, dest, coins, network_fee_mojos, *,
                     change_ph=None, reserve_fee=True, bind=True, omit_sibling_binding=False):
    """The production Chia CAT wallet uses a CAT announcement to bind its tandem native fee."""
    pays = Offer.notarize_payments({asset:[CreateCoin(dest,uint64(net),[dest])]}, [coin])
    drivers = {i:chia_cat_driver(i) for i in (asset, holder['asset'])}
    cat_message = std_hash(coin.name())
    cat_conditions = [[51, OFFER_MOD_HASH, int(coin.amount)], [60, cat_message], [85, deadline],
                      *[a.to_program() for a in Offer.calculate_announcements(pays,drivers)]]
    wallet = holder['wallet']
    cat = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [SpendableCAT(coin,holder['asset'],wallet,
        solution_for_conditions(cat_conditions),lineage_proof=holder['lineage'])])
    pivot, *others = coins
    change_amount = sum(x.amount for x in coins) - network_fee_mojos
    assert change_amount >= 0
    xch_change = Coin(pivot.name(), change_ph or wallet.get_tree_hash(),uint64(change_amount))
    message = std_hash(b''.join([x.name() for x in coins]) + (xch_change.name() if change_amount else b''))
    xch_conditions = [[60,message]]
    if change_amount:
        xch_conditions.append([51,xch_change.puzzle_hash,change_amount])
    if reserve_fee:
        xch_conditions.append([52,network_fee_mojos])
    if bind:
        xch_conditions.append([61,std_hash(coin.name()+cat_message)])
    maker = [*cat.coin_spends, make_spend(pivot,wallet,solution_for_conditions(xch_conditions))]
    for sibling in others:
        conditions = [] if omit_sibling_binding else [[61,std_hash(pivot.name()+message)]]
        maker.append(make_spend(sibling,wallet,solution_for_conditions(conditions)))
    signed = sign_bundle(SpendBundle(maker,G2Element()), [holder['key']])
    return Offer(pays,WalletSpendBundle(signed.coin_spends,signed.aggregated_signature),drivers)
