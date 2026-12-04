import pytest
from dataclasses import replace
from hashlib import sha256
from chia_rs import AugSchemeMPL, G2Element, Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    calculate_synthetic_secret_key,
    DEFAULT_HIDDEN_PUZZLE_HASH,
)
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Result
from solslot_puzzles.holder_resale import (
    Terms,
    prepare,
    seller_review,
    cancel_spend,
    seller_identity,
)
from solslot_puzzles.testing.holder_resale_fixture import (
    verified_sale_fixture,
    signed,
    b32,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_first", [False, True])
async def test_open_listing_exact_payee_change_and_verified_buyer(cancel_first):
    async with verified_sale_fixture() as (
        sim,
        client,
        (seller, buyer),
        deed,
        keys,
        coin,
    ):
        now = int(sim.timestamp)
        terms = Terms(b32(91), 75_000, now + 3600, b32(90))
        order = seller_identity(seller, deed, terms)
        kw = dict(
            seller=seller,
            buyer=buyer,
            deed=deed,
            terms=terms,
            now=now,
            timestamp=now,
            funding_coin=coin,
            funding_public_key=keys[1].get_g1(),
            fee=37,
        )
        sale = prepare(**kw)
        maker = signed([seller_review(seller, deed, terms)], [keys[0]])
        assert (await client.push_tx(maker))[0] != Result.SUCCESS
        buyerkeys = [
            keys[1],
            calculate_synthetic_secret_key(keys[1], DEFAULT_HIDDEN_PUZZLE_HASH),
        ]
        bsig = signed(
            [sale.receiver_spend, sale.payment_spend], buyerkeys
        ).aggregated_signature
        original = bytes(sale.buyer_offer(bsig))
        full = sale.settle(maker.aggregated_signature, original, bsig)
        for t in (
            replace(terms, payee=b32(92)),
            replace(terms, amount=75001),
            replace(terms, nonce=b32(89)),
        ):
            changed = prepare(**{**kw, "terms": t})
            with pytest.raises(ValueError):
                changed.settle(maker.aggregated_signature, original, bsig)
            own_sig = signed(
                [changed.receiver_spend, changed.payment_spend], buyerkeys
            ).aggregated_signature
            wrong = changed.settle(
                maker.aggregated_signature, bytes(changed.buyer_offer(own_sig)), own_sig
            )
            assert (await client.push_tx(wrong))[0] != Result.SUCCESS
        for i in range(len(full.coin_spends)):
            fragment = WalletSpendBundle(
                [x for j, x in enumerate(full.coin_spends) if j != i],
                full.aggregated_signature,
            )
            assert (await client.push_tx(fragment))[0] != Result.SUCCESS
        if cancel_first:
            c = signed([cancel_spend(seller, order, terms.expires)], [keys[0]])
            assert (await client.push_tx(c))[0] == Result.SUCCESS
            await sim.farm_block()
            assert (await client.push_tx(full))[0] != Result.SUCCESS
            assert (
                await client.get_coin_record_by_name(deed.coin.name())
            ).spent is False
        else:
            assert (await client.push_tx(full)) == (Result.SUCCESS, None)
            await sim.farm_block()
            payees = [
                c
                for c in full.additions()
                if c.puzzle_hash == terms.payee and c.amount == terms.amount
            ]
            assert (
                len(payees) == 1
                and (await client.get_coin_record_by_name(payees[0].name())).coin
                == payees[0]
            )
            assert (
                await client.get_coin_record_by_name(sale.output.coin.name())
            ).coin == sale.output.coin
            change = Coin(
                coin.name(),
                coin.puzzle_hash,
                uint64(int(coin.amount) - terms.amount - 37),
            )
            assert (await client.get_coin_record_by_name(change.name())).coin == change
            assert (await client.push_tx(full))[0] != Result.SUCCESS
