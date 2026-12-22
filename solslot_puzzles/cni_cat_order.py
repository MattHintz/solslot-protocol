"""Only the current mainnet generation and the three reviewed CATs. No settlement authority."""

from types import SimpleNamespace

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import (
    CAT_MOD,
    construct_cat_puzzle,
    get_innerpuzzle_from_puzzle,
)
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia_puzzles_py.programs import DELEGATED_PUZZLE_FEEDER, SINGLETON_MEMBER
from chia_rs.sized_bytes import bytes32

from .generation_registry import singleton_struct
from .primary_purchase_v2_driver import chia_cat_driver

GENERATION = bytes32.fromhex(
    "98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63"
)
SOLS = bytes32.fromhex(
    "566613671421ce11274cc0b181ad7466968aae5e29886d876d4ace89e2fb300f"
)
APPROVED = frozenset(
    bytes32.fromhex(a)
    for a in (
        "fa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d",
        "bbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e",
        "634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c",
    )
)


def require(ok):
    if not ok:
        raise ValueError("CNI_CAT_ORDER_CHANGED")


def primary_hash(launcher):
    member = Program.from_bytes(SINGLETON_MEMBER).curry(singleton_struct(launcher))
    feeder = Program.from_bytes(DELEGATED_PUZZLE_FEEDER).curry(member)
    return Program.to([2, 5, 7]).curry(0, feeder).get_tree_hash()


def review_cat_controller(offer, generation, sols, asset, launcher, destination):
    require(
        generation == GENERATION
        and sols == SOLS
        and asset in APPROVED
        and launcher != bytes32.zeros
        and primary_hash(launcher) == destination
    )
    try:
        controls = []
        for sp in offer._bundle.coin_spends:
            mod, args = Program.from_bytes(bytes(sp.puzzle_reveal)).uncurry()
            if mod == SINGLETON_MOD:
                struct, _inner = args.as_iter()
                require(struct == singleton_struct(launcher) and sp.coin.amount == 1)
                controls.append(sp.coin)
        (controller,) = controls
        vault = SimpleNamespace(launcher=launcher, primary=destination, coin=controller)
        expiry = offer.absolute_valid_times_ban_relatives().max_time
        require(expiry is not None and expiry > 0)
        q = SimpleNamespace(
            paid=offer.get_offered_amounts()[asset],
            received=offer.get_requested_amounts()[sols],
            expiry=int(expiry),
        )
        verify_conditions(offer, q, asset, vault)
    except (
        TypeError,
        IndexError,
        ValueError,
        KeyError,
        AttributeError,
        OverflowError,
        RuntimeError,
    ) as exc:
        raise ValueError("CNI_CAT_ORDER_CHANGED") from exc
    return controller


def verify_conditions(offer, q, asset, vault):
    require(
        offer.get_offered_amounts() == {asset: q.paid}
        and offer.get_requested_amounts() == {SOLS: q.received}
    )
    require(
        set(offer.driver_dict) == {vault.launcher, asset, SOLS}
        and offer.driver_dict[SOLS] == chia_cat_driver(SOLS)
        and offer.driver_dict[asset] == chia_cat_driver(asset)
    )
    (pay,) = offer.requested_payments[SOLS]
    require(
        pay.puzzle_hash == vault.primary == primary_hash(vault.launcher)
        and pay.amount == q.received
    )
    spends = offer._bundle.coin_spends
    require(
        len(spends) == 2
        and len(offer._bundle.removals()) == 2
        and not (
            {x.name() for x in offer._bundle.additions()}
            & {x.coin.name() for x in spends}
        )
    )
    (ctrl,) = [s for s in spends if s.coin == vault.coin]
    (money,) = [s for s in spends if s.coin != vault.coin]
    require(money.coin.amount >= q.paid)
    limit = 100_000_000

    def run(p, s):
        nonlocal limit
        used, res = p.run_with_cost(limit, s)
        limit -= used
        rows = list(res.as_iter())
        require(len(rows) < 128)
        return rows

    def pair(sp):
        p, s = (
            Program.from_bytes(bytes(sp.puzzle_reveal)),
            Program.from_bytes(bytes(sp.solution)),
        )
        require(p.get_tree_hash() == sp.coin.puzzle_hash)
        return p, s

    cp, cs = pair(ctrl)
    mp, ms = pair(money)
    crows = run(cp, cs)
    inner = get_innerpuzzle_from_puzzle(mp)
    require(
        inner.get_tree_hash() == vault.primary
        and construct_cat_puzzle(CAT_MOD, asset, inner) == mp
    )
    full = run(mp, ms)
    mrows = run(inner, ms.first())
    expected = [[51, OFFER_MOD_HASH, q.paid], [85, q.expiry]]
    if money.coin.amount > q.paid:
        expected.append([51, vault.primary, int(money.coin.amount) - q.paid])
    expected.extend(
        a.to_program()
        for a in offer.calculate_announcements(
            offer.requested_payments, offer.driver_dict
        )
    )
    require(
        sorted(bytes(Program.to(x)) for x in expected)
        == sorted(bytes(x) for x in mrows if x.first().as_int() != 67)
    )
    (recv,) = [list(x.as_iter()) for x in mrows if x.first().as_int() == 67]
    require(
        len(recv) == 4
        and recv[1].as_int() == 23
        and recv[3].as_atom() == vault.coin.puzzle_hash
        and len(recv[2].as_atom()) == 32
    )
    send = Program.to([66, 23, recv[2].as_atom(), money.coin.name()])
    creates = [list(x.as_iter()) for x in crows if x.first().as_int() == 51]
    require(
        len(creates) == 1
        and creates[0][1].as_atom() == vault.coin.puzzle_hash
        and creates[0][2].as_int() == 1
    )
    require([x for x in crows if x.first().as_int() in (52, 66, 67)] == [send])
    require(
        [x for x in full if x.first().as_int() in (52, 66, 67)] == [Program.to(recv)]
    )
    require(sorted(x.first().as_int() for x in crows) == [51, 66, 71, 72, 73])
    require(len(creates[0]) == 3)
