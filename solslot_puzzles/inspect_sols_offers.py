"""Inspect and group original Testnet11 SOLS buyer .offer files locally, without a wallet or node."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys

from chia.consensus.condition_tools import (
    conditions_dict_for_solution,
    pkm_pairs_for_conditions_dict,
)
from chia_rs import AugSchemeMPL, G2Element
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_batch_orders import (
    MAX_BATCH_ORDERS,
    combine_buyer_orders,
    funding_progress,
    inspect_buyer_offer,
)
from solslot_puzzles.native_offer_file import read_native_offer
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver

# Chia Testnet11 AGG_SIG_ME domain used by the native batch API.
TESTNET11_AGG_SIG_DATA = bytes.fromhex(
    "37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615"
)
MAX_TEXT_BYTES = 2_000_000


def hash_id(text):
    if not isinstance(text, str) or not re.fullmatch(r"0x[0-9a-f]{64}", text):
        raise ValueError("Use a full lowercase 0x-prefixed Chia identifier.")
    value = bytes32.from_hexstr(text)
    if value == bytes32.zeros:
        raise ValueError("A zero identifier is unavailable.")
    return value


def read_original(path):
    # A pipe or device must not block the command. Only inspect bounded regular files.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_TEXT_BYTES:
            raise ValueError("Expected a bounded regular .offer file.")
        data = stream.read(MAX_TEXT_BYTES + 1)
    if len(data) != info.st_size:
        raise ValueError("The .offer file changed during inspection.")
    return data


def check_bls(offer):
    """Check BLS conditions in the original wallet spends, not a fabricated completed bundle."""
    keys, messages = [], []
    for spend in offer._bundle.coin_spends:
        conditions = conditions_dict_for_solution(
            spend.puzzle_reveal, spend.solution, 100_000_000
        )
        for key, msg in pkm_pairs_for_conditions_dict(
            conditions, spend.coin, TESTNET11_AGG_SIG_DATA
        ):
            keys.append(key)
            messages.append(msg)
    sig = offer._bundle.aggregated_signature
    if (keys and not AugSchemeMPL.aggregate_verify(keys, messages, sig)) or (
        not keys and sig != G2Element()
    ):
        raise ValueError("The original offer has an invalid Testnet11 BLS signature.")
    # Some native puzzles have no BLS conditions. Do not describe that as a verified maker signature.
    return len(keys)


def inspect_group(paths, *, generation, sols_asset, payment_asset, target):
    if not 1 <= len(paths) <= MAX_BATCH_ORDERS:
        raise ValueError(f"Select between 1 and {MAX_BATCH_ORDERS} original offers.")
    gen, sols = hash_id(generation), hash_id(sols_asset)
    tender = None if payment_asset == "txch" else hash_id(payment_asset)
    if tender == sols:
        raise ValueError("SOLS cannot be its own payment asset.")
    if type(target) is not int or not 0 < target < 2**64:
        raise ValueError(
            "The reference price must be positive whole payment units below 2^64."
        )
    orders, rows = [], []
    for index, path in enumerate(paths, 1):
        data = read_original(path)
        offer = read_native_offer(data.strip().decode("ascii"))
        pays = offer.requested_payments.get(sols)
        if not pays or len(pays) != 1:
            raise ValueError(
                "An offer does not request exactly one payment of the expected SOLS CAT."
            )
        row = inspect_buyer_offer(
            offer,
            generation=gen,
            sols_asset=sols,
            sols_driver=chia_cat_driver(sols),
            payment_asset=tender,
            destination_inner_hash=pays[0].puzzle_hash,
            approved_payment_assets=frozenset([tender]) if tender else frozenset(),
        )
        bls = check_bls(offer)
        orders.append(row)
        rows.append(
            dict(
                fileNumber=index,
                originalFileSha256=sha256(data).hexdigest(),
                orderId="0x" + row.order_id.hex(),
                offeredAtomic=str(row.payment_amount),
                requestedSolsAtomic=str(row.sols_amount),
                destinationInnerPuzzleHash="0x" + row.destination_inner_hash.hex(),
                verifiedBlsConditions=bls,
            )
        )
    group = combine_buyer_orders(tuple(orders))
    progress = funding_progress(group, target)
    return dict(
        schema="solslot.offline-sols-buyers.v1",
        scope="OFFLINE_REVIEW_ONLY",
        signatureNetwork="testnet11",
        suppliedGenerationId=generation,
        suppliedSolsAssetId=sols_asset,
        suppliedPaymentAsset=payment_asset,
        orderCount=len(rows),
        orders=rows,
        groupCommitment="0x" + group.commitment.hex(),
        offeredAtomic=str(group.payment_amount),
        requestedSolsAtomic=str(group.requested_sols),
        referenceTargetAtomic=str(target),
        remainingAtomic=str(progress["remainingAmount"]),
        cashThresholdMet=progress["cashThresholdMet"],
        inputsRechecked=False,
        settlementReady=False,
        livePriceChecked=False,
        governedRouteChecked=False,
        inventoryChecked=False,
        warning="The selected files and supplied target describe a possible group. No live price, eligible deed, reserve settlement, chain input status or network fee was verified.",
    )


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--generation",
        required=True,
        help="Expected deployment generation. File inspection cannot prove that this is current.",
    )
    p.add_argument("--sols-asset", required=True, help="Expected SOLS CAT ID.")
    p.add_argument(
        "--payment-asset",
        required=True,
        help="txch or the expected Chia CAT ID. No tickers or EVM addresses.",
    )
    p.add_argument(
        "--target-atomic",
        required=True,
        type=int,
        help="Reference whole-deed target in atomic payment units. This is not a quote.",
    )
    p.add_argument("offers", nargs="+", type=Path, metavar="FILE.offer")
    args = p.parse_args(argv)
    try:
        report = inspect_group(
            args.offers,
            generation=args.generation,
            sols_asset=args.sols_asset,
            payment_asset=args.payment_asset,
            target=args.target_atomic,
        )
    except (
        ValueError,
        OSError,
        TypeError,
        RuntimeError,
        AssertionError,
        KeyError,
    ) as exc:
        print(f"Offer review failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
