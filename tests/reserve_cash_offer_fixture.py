"""Real Chia CATs and a real signature under a test-only key. Neither token has live value.
The synthetic tender asset isolates the cash-exit branch from SOLS genesis."""
from dataclasses import replace
import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.puzzles.tails import GENESIS_BY_ID_MOD
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk, calculate_synthetic_secret_key, DEFAULT_HIDDEN_PUZZLE_HASH, solution_for_conditions
from chia.wallet.conditions import CreateCoin
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.trading.offer import Offer,OFFER_MOD_HASH
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import AugSchemeMPL,Coin,G2Element,SpendBundle
from chia_rs.sized_ints import uint64
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from solslot_puzzles.generation_available_cash import accounting,prepare_cash_exit,compiled
from tests.test_generation_primary_batch_native import sign_bundle
from tests.test_generation_governance_native import push

def cat_ph(asset,inner):
    return construct_cat_puzzle(CAT_MOD,asset,inner).get_tree_hash_precalc(inner)

async def issue_holder_asset(c,*,exclude):
    acs=Program.to(1)
    await c['sim'].farm_block(acs.get_tree_hash())
    origins=await c['client'].get_coin_records_by_puzzle_hash(acs.get_tree_hash(),include_spent_coins=False)
    origin=next(i.coin for i in origins if i.coin!=exclude and i.coin.amount>90_000)
    sk=AugSchemeMPL.key_gen(b'only simulator cash exit wallet.'); wallet=puzzle_for_pk(sk.get_g1())
    synth=calculate_synthetic_secret_key(sk,DEFAULT_HIDDEN_PUZZLE_HASH)
    tail=GENESIS_BY_ID_MOD.curry(origin.name()); asset=tail.get_tree_hash()
    eve=Coin(origin.name(),cat_ph(asset,acs.get_tree_hash()),uint64(90_000))
    parent=make_spend(origin,acs,Program.to([[51,eve.puzzle_hash,90_000],[51,acs.get_tree_hash(),int(origin.amount)-90_000]]))
    cat=SpendableCAT(eve,asset,acs,Program.to([[51,wallet.get_tree_hash(),30_000],[51,wallet.get_tree_hash(),60_000],[51,[],-113,tail,[]]]),limitations_program_reveal=tail)
    issued=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[cat])
    await push(c,[parent,*issued.coin_spends])
    return dict(asset=asset,coins=[Coin(eve.name(),cat_ph(asset,wallet.get_tree_hash()),uint64(a)) for a in (30_000,60_000)],lineage=LineageProof(eve.parent_coin_info,acs.get_tree_hash(),eve.amount),wallet=wallet,key=synth)

def original_offer(holder,coin,asset,net,deadline):
    dest=holder['wallet'].get_tree_hash()
    pays=Offer.notarize_payments({asset:[CreateCoin(dest,uint64(net),[dest])]},[coin])
    drivers={i:chia_cat_driver(i) for i in (asset,holder['asset'])}
    conds=[[51,OFFER_MOD_HASH,int(coin.amount)],*[v.to_program() for v in Offer.calculate_announcements(pays,drivers)],[85,deadline]]
    unsigned=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[SpendableCAT(coin,holder['asset'],holder['wallet'],solution_for_conditions(conds),lineage_proof=holder['lineage'])])
    signed=sign_bundle(unsigned,[holder['key']])
    return Offer(pays,WalletSpendBundle(signed.coin_spends,signed.aggregated_signature),drivers)

async def prove_exit(c,holder,pool,funding_offer,asset,backing,rewards,company,reserve,sibling):
    client=c['client']; sim=c['sim']
    cash=Coin(funding_offer.name(),cat_ph(asset,backing),861300)
    lineage=LineageProof(funding_offer.parent_coin_info,OFFER_MOD_HASH,funding_offer.amount)
    deadline=int(sim.timestamp)+1000
    coin=holder['coins'][0]
    gross,parts=accounting(assets=861300000,total=90001,reserve=1,tender=30000,cash=861300)
    signed=original_offer(holder,coin,asset,parts[0],deadline)
    # Exact signed native offer survives file serialization, without signer access in settlement.
    original=Offer.from_bytes(bytes(signed))
    policy=compiled('generation_available_cash_policy_v1')
    kw=dict(policy=policy,pool=pool,cash=cash,cash_lineage=lineage,original=original,expires=deadline)
    # This earlier funded-claim stress fixture deliberately seeded an unrelated
    # pool outside the registered genesis. It must not be advertised for cash.
    # Native issuance, settlement, and cancellation now use the anchored fixture.
    from tests.test_generation_transactions_native import tip
    with pytest.raises(ValueError,match='registered component'):
        prepare_cash_exit(**kw,registry_tip=tip(c['registry_coin']))
    for preserved in (cash,coin,sibling):
        assert not (await client.get_coin_record_by_name(preserved.name())).spent
    return dict(syntheticTender=True,unregisteredPoolRejected=True)
