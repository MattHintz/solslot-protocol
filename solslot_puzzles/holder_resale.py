"""Non-custodial open listing for verified native-XCH vaults, prospective module.

No key material, RPC or broadcast. All xch amounts are integer mojos. A seller
authorization can be matched against different eligible buyers, but can pay
only the originally signed payee and price. A buyer's native Offer cannot
settle unless that exact deed moves to their specific verified vault.
"""

from dataclasses import dataclass
from hashlib import sha256
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.trading.offer import Offer, NotarizedPayment, OFFER_MOD_HASH
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    puzzle_for_pk,
    puzzle_for_synthetic_public_key,
    solution_for_conditions,
)
from chia_rs import G1Element, G2Element
from chia_rs.sized_ints import uint64
from chia_rs.sized_bytes import bytes32
from . import load_puzzle
from .generation_transactions import SingletonTip
from .generation_deed_custody import HeldSmartDeedTip
from .vault_driver import puzzle_for_p2_vault, DEFAULT_IDENTITY_ATTEST_ROOT

MODULE = "vault_holder_resale_v1.clsp"


def strict_positive(x):
    return type(x) is int and 0 < x < 2**64


@dataclass(frozen=True)
class Terms:
    payee: bytes32
    amount: int
    expires: int
    nonce: bytes32

    def values(self):
        if (
            not isinstance(self.payee, bytes32)
            or self.payee == bytes32.zeros
            or not isinstance(self.nonce, bytes32)
            or self.nonce == bytes32.zeros
            or not strict_positive(self.amount)
            or not strict_positive(self.expires)
        ):
            raise ValueError("invalid TXCH sale terms")
        return [self.payee, self.amount, self.expires, self.nonce]


def vault_fields(v):
    if not isinstance(v, SingletonTip):
        raise ValueError("missing verified native vault tip")
    v.validate()
    module, args = v.inner.uncurry()
    fields = list(args.as_iter())
    if (
        module != load_puzzle(MODULE)
        or len(fields) != 9
        or fields[2].as_int() != 1
        or fields[4].as_atom() in (bytes(DEFAULT_IDENTITY_ATTEST_ROOT), bytes(32))
        or fields[5].as_atom() == bytes(32)
    ):
        raise ValueError(
            "paid sale requires a verified BLS vault with the paid-sale program"
        )
    return fields


def seller_identity(seller, deed, terms):
    sf = vault_fields(seller)
    if not isinstance(
        deed, HeldSmartDeedTip
    ) or deed.validate().inner != puzzle_for_p2_vault(seller.launcher_id):
        raise ValueError("deed is not held by this seller")
    lid = Program.to(
        [
            b"SOLSLOT_PAID_DEED_TXCH_V1",
            sf[7],
            seller.coin.name(),
            deed.launcher_id,
            deed.coin.name(),
            terms.values(),
        ]
    ).get_tree_hash()
    return lid


def op(v, action, parameters):
    return v.spend(
        Program.to(
            [v.coin.name(), v.inner.get_tree_hash(), v.coin.amount, action, parameters]
        )
    )


def seller_review(seller, deed, terms):
    seller_identity(seller, deed, terms)
    return op(seller, b"Q", [deed.launcher_id, deed.coin.name(), terms.values()])


def cancel_spend(seller, lid, expires):
    vault_fields(seller)
    if not strict_positive(expires):
        raise ValueError("invalid cancellation deadline")
    return op(seller, b"C", [lid, expires])


def wallet_puzzle(pk, expected_hash):
    for p in (puzzle_for_pk(pk), puzzle_for_synthetic_public_key(pk)):
        if p.get_tree_hash() == expected_hash:
            return p
    raise ValueError(
        "wallet puzzle must match the raw or synthetic enrolled public key"
    )


def cancel_fee_spend(seller, lid, expires, funding_coin, pk, fee):
    fields = vault_fields(seller)
    fund = wallet_puzzle(pk, funding_coin.puzzle_hash)
    if (
        bytes(pk) != fields[1].as_atom()
        or fund.get_tree_hash() != funding_coin.puzzle_hash
    ):
        raise ValueError("cancellation payment must belong to the seller")
    if not strict_positive(fee) or fee > funding_coin.amount:
        raise ValueError("invalid cancellation fee")
    change = int(funding_coin.amount) - fee
    announcement = Program.to([b"SOLSLOT_CANCEL_PAID_V1", lid, expires]).get_tree_hash()
    conditions = [
        [61, sha256(seller.coin.name() + announcement).digest()],
        [52, fee],
        [85, expires],
    ]
    if change:
        conditions.append([51, funding_coin.puzzle_hash, change])
    return make_spend(funding_coin, fund, solution_for_conditions(conditions)), change


@dataclass(frozen=True)
class Sale:
    listing: bytes32
    seller_spend: object
    receiver_spend: object
    deed_spend: object
    payment_spend: object
    output: object
    receiver_tip: object
    terms: Terms
    fee: int
    change: int

    def buyer_offer(self, sig):
        return Offer(
            {}, WalletSpendBundle([self.receiver_spend, self.payment_spend], sig), {}
        )

    def maker_offer(self, sig):
        request = {
            None: [
                NotarizedPayment(
                    self.terms.payee,
                    uint64(self.terms.amount),
                    None,
                    nonce=self.listing,
                )
            ]
        }
        return Offer(
            request, WalletSpendBundle([self.seller_spend, self.deed_spend], sig), {}
        )

    def settle(self, maker_sig, original_buyer_offer, buyer_sig):
        # Retain original offered bytes. Never turn a parsed 'summary' into a new payment.
        if len(original_buyer_offer) > 2_000_000:
            raise ValueError("offer too large")
        received = Offer.from_bytes(original_buyer_offer)
        if (
            bytes(received) != original_buyer_offer
            or bytes(self.buyer_offer(buyer_sig)) != original_buyer_offer
        ):
            raise ValueError("buyer Offer differs from reviewed spends or signature")
        bundle = Offer.aggregate(
            [self.maker_offer(maker_sig), received]
        ).to_valid_spend()
        if (
            sum(c.amount for c in bundle.removals())
            - sum(c.amount for c in bundle.additions())
            != self.fee
        ):
            raise ValueError("final fee differs from the buyer review")
        return bundle


def prepare(
    *, seller, buyer, deed, terms, now, timestamp, funding_coin, funding_public_key, fee
):
    sf = vault_fields(seller)
    bf = vault_fields(buyer)
    lid = seller_identity(seller, deed, terms)
    if seller.launcher_id == buyer.launcher_id or sf[5:] != bf[5:]:
        raise ValueError(
            "two distinct verified vaults in the same program are required"
        )
    if not (
        strict_positive(now)
        and strict_positive(timestamp)
        and abs(now - timestamp) < 120
        and now < terms.expires
    ):
        raise ValueError("review expired or chain clock stale")
    if type(fee) is not int or not 0 <= fee < 2**64:
        raise ValueError("bad fee")
    if bytes(funding_public_key) != bf[1].as_atom():
        raise ValueError("funding key is not the receiving wallet")
    funding = wallet_puzzle(funding_public_key, funding_coin.puzzle_hash)
    if funding.get_tree_hash() != funding_coin.puzzle_hash:
        raise ValueError("wallet coin does not match signer")
    change = int(funding_coin.amount) - terms.amount - fee
    if change < 0:
        raise ValueError("insufficient TXCH")
    target = puzzle_for_p2_vault(buyer.launcher_id)
    box = [*bf[:5], buyer.inner.get_tree_hash(), buyer.coin.name()]
    s = op(
        seller,
        b"P",
        [
            deed.launcher_id,
            deed.coin.name(),
            timestamp,
            b"",
            load_puzzle(MODULE).get_tree_hash(),
            box,
            terms.values(),
        ],
    )
    r = op(
        buyer,
        b"R",
        [
            seller.coin.puzzle_hash,
            seller.coin.name(),
            deed.launcher_id,
            deed.coin.name(),
            timestamp,
            b"",
            terms.values(),
        ],
    )
    ds = deed.spend(
        Program.to(
            [
                seller.inner.get_tree_hash(),
                seller.coin.name(),
                deed.launcher_id,
                deed.inner.get_tree_hash(),
                deed.coin.amount,
                target.get_tree_hash(),
                deed.coin.name(),
            ]
        )
    )
    msg = (
        b"S"
        + Program.to(
            [
                b"VSX1",
                seller.coin.name(),
                deed.coin.name(),
                deed.launcher_id,
                target.get_tree_hash(),
            ]
        ).get_tree_hash()
    )
    condition = [
        [51, OFFER_MOD_HASH, terms.amount],
        [61, sha256(deed.coin.name() + msg).digest()],
        [85, min(terms.expires, timestamp + 120)],
    ]
    requested = {
        None: [NotarizedPayment(terms.payee, uint64(terms.amount), None, nonce=lid)]
    }
    condition.append(Offer.calculate_announcements(requested, {})[0].to_program())
    if change:
        condition.append([51, funding_coin.puzzle_hash, change])
    if fee:
        condition.append([52, fee])
    pay = make_spend(funding_coin, funding, solution_for_conditions(condition))
    return Sale(
        lid,
        s,
        r,
        ds,
        pay,
        deed.advanced(ds, target),
        buyer.advanced(r, buyer.inner),
        terms,
        fee,
        change,
    )
