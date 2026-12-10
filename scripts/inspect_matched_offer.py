"""Inspect a fully matched .offer with Chia's own decoder, entirely offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from solslot_puzzles.native_offer_file import read_native_offer

MAX_TEXT_BYTES = 2_000_000


def read_file(path: Path, limit: int) -> bytes:
    with path.open("rb") as f:
        text = f.read(limit + 1)
    if not 0 < len(text) <= limit:
        raise ValueError("The Offer file is empty or exceeds the size supported by this tool.")
    return text.strip()


def inspect_offer(path: Path, expected: str | None = None):
    text = read_file(path, MAX_TEXT_BYTES)
    if not text.startswith(b"offer1"):
        raise ValueError("Select a native Chia .offer file.")
    offer = read_native_offer(text.decode("ascii"), single_request=False)
    if not offer.is_valid() or not offer.get_requested_amounts() or any(offer.arbitrage().values()):
        raise ValueError("This Offer still has unmatched terms. Open the original in your wallet.")
    bundle = offer.to_valid_spend()
    ident = "0x" + bundle.name().hex()
    if expected is not None and ident != "0x" + expected.lower().removeprefix("0x"):
        raise ValueError("The transaction ID differs from the one you reviewed.")
    info = {
        "spendBundleId": ident,
        "matchedOfferSha256": hashlib.sha256(text).hexdigest(),
        "coinSpends": len(bundle.coin_spends),
        "feeMojos": str(offer.fees()),
    }
    return info, bundle


def write_new_transaction(path: Path, bundle, *, node_request: bool = False) -> None:
    # Preserve a previous signed review. Keep native amounts as exact integers.
    payload = bundle.to_json_dict()
    if node_request:
        payload = {"spend_bundle": payload}
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(payload, f, separators=(",", ":"))
        f.write("\n")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("offer", type=Path)
    p.add_argument("--expect", metavar="SPEND_BUNDLE_ID", help="ID on your saved review")
    p.add_argument("--network", choices=("testnet11", "mainnet"), default="testnet11",
                   help="explicit trusted network for a saved gift review (default: testnet11)")
    p.add_argument("--gift-review", type=Path, metavar="SAVED_REVIEW_JSON",
                   help="verify a completed zero-price transfer using the separately saved original wallet review")
    output = p.add_mutually_exclusive_group()
    output.add_argument("--write-transaction", type=Path, metavar="NEW_JSON_FILE",
                        help="save the decoded signed Chia spend bundle")
    output.add_argument("--write-node-request", type=Path, metavar="NEW_JSON_FILE",
                        help="save an exact push_tx request for your own full node without submitting it")
    args = p.parse_args()
    if args.gift_review and not args.expect:
        p.error("A gift requires --expect from the separately reviewed signed receipt.")
    if (args.write_transaction or args.write_node_request) and not args.expect:
        p.error("Compare the ID on the saved review with --expect before exporting.")
    try:
        if args.gift_review:
            from solslot_puzzles.verified_gift_file import inspect_verified_gift
            info, bundle = inspect_verified_gift(
                read_file(args.offer, MAX_TEXT_BYTES).decode("ascii"),
                json.loads(read_file(args.gift_review, MAX_TEXT_BYTES)),
                args.expect,
                network=args.network,
            )
        else:
            info, bundle = inspect_offer(args.offer, args.expect)
        if args.write_transaction:
            write_new_transaction(args.write_transaction, bundle)
        if args.write_node_request:
            write_new_transaction(args.write_node_request, bundle, node_request=True)
    except (ValueError, OSError, UnicodeError, RuntimeError, AssertionError) as exc:
        p.exit(1, f"Unable to verify the Offer: {exc}\n")
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
