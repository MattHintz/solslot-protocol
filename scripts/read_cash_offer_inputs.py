"""Prepare a cash-exchange quote from the public transactions on your local Chia node."""

import argparse
import asyncio
import json
import os
import tempfile
from pathlib import Path

from aiohttp import ClientError
from chia.full_node.full_node_rpc_client import FullNodeRpcClient
from chia.types.blockchain_format.program import Program
from chia.util.config import load_config
from chia.util.default_root import DEFAULT_ROOT_PATH
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint16

from solslot_puzzles.cash_node_quote import Source, node_quote


def write_new(path, doc):
    data = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")
    path = Path(path)
    # Publish only a complete file. A race with any other creator must fail.
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".solslot-cash-", mode="wb"
    ) as staged:
        staged.write(data)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)


def hex_id(v):
    try:
        return bytes32.from_hexstr(v)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Expected a 32-byte public coin or asset ID"
        ) from None


def public_inner(path):
    if path is None:
        return None
    with path.open("rb") as f:
        v = f.read(1_200_001)
    if len(v) > 1_200_000:
        raise ValueError("The public puzzle file exceeds the limit")
    raw = bytes.fromhex(v.decode("ascii").strip().removeprefix("0x"))
    obj = Program.from_bytes(raw)
    if bytes(obj) != raw:
        raise ValueError("Noncanonical public vault inner")
    return obj


async def run(args):
    root = args.chia_root
    config = load_config(root, "config.yaml")
    if config.get("selected_network") != "testnet11":
        raise ValueError("Select your own Testnet11 node configuration")
    # Use only localhost and the Chia client's ordinary TLS loading. Never read a wallet keystore.
    async with FullNodeRpcClient.create_as_context(
        "127.0.0.1", uint16(config["full_node"]["rpc_port"]), root, config
    ) as node:
        async with asyncio.timeout(90):
            result, height = await node_quote(
                node,
                Source(args.pool, args.vault, args.asset, args.cash_coin, args.sgt_eve),
                args.tender_mojos,
                vault_inner=public_inner(args.vault_inner),
                pool_coin=args.pool_coin,
                registry_coin=args.registry_coin,
            )
    write_new(args.out, result)
    return {
        "height": height,
        "quote": result["quote"],
        "file": str(args.out),
        "signed": False,
        "submitted": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name, help_ in [
        ("pool", "known reserve pool launcher"),
        ("vault", "your receiving vault launcher"),
        ("asset", "expected settlement CAT asset ID"),
        ("cash-coin", "one currently unspent protected reserve CAT"),
        ("sgt-eve", "original spent SGT issuance CAT"),
    ]:
        parser.add_argument("--" + name, required=True, type=hex_id, help=help_)
    parser.add_argument(
        "--pool-coin",
        type=hex_id,
        help="pin an independently observed current pool coin",
    )
    parser.add_argument(
        "--registry-coin",
        type=hex_id,
        help="pin an independently observed current governance registry coin",
    )
    parser.add_argument(
        "--vault-inner",
        type=Path,
        help="optional public wallet puzzle reveal, serialized as hex; required when its current puzzle has never been revealed",
    )
    parser.add_argument(
        "--tender-mojos",
        required=True,
        type=int,
        help="SOLS atomic units, 1000 per SOLS",
    )
    parser.add_argument("--chia-root", type=Path, default=DEFAULT_ROOT_PATH)
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    try:
        print(json.dumps(asyncio.run(run(a)), indent=2))
    except (
        ValueError,
        TypeError,
        OSError,
        RuntimeError,
        KeyError,
        AssertionError,
        ClientError,
    ) as exc:
        parser.exit(1, "Unable to prepare the quote. " + str(exc) + "\n")


if __name__ == "__main__":
    main()
