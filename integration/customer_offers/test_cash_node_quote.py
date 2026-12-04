"""Real issuance, replay and private Testnet11-domain consensus; no website dependencies in the reader."""

import json
import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import (
    SINGLETON_LAUNCHER_HASH,
    launch_conditions_and_coinsol,
)
from chia.wallet.trading.offer import Offer
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from holder_testnet_domains import testnet11_simulator_constants as native_network  # noqa: F401
from test_holder_cash_http import signed_file

from scripts.read_cash_offer_inputs import write_new
from solslot_puzzles.cash_node_quote import Source, node_quote
from solslot_puzzles.cash_offer_inputs import match_offline
from solslot_puzzles.vault_driver import (
    puzzle_for_vault_inner,
    puzzle_hash_for_p2_vault,
)
from tests.test_cash_generation_lineage_private import (
    generation,  # noqa: F401
    prepare_all_cash_reserve,
)


class LocalReadNode:
    """Exactly the RPC read interface, backed by a real in-memory node. No submit method."""

    def __init__(self, p):
        self.chain, self.sim = p["cl"], p["sim"]
        self.network = "testnet11"
        self.synced = True

    async def get_network_info(self):
        return dict(
            network_name=self.network,
            network_prefix="txch",
            genesis_challenge=self.sim.defaults.GENESIS_CHALLENGE.hex(),
        )

    async def get_constants(self):
        return self.sim.defaults

    async def get_blockchain_state(self):
        return dict(
            peak=self.sim.block_records[-1],
            sync=dict(synced=self.synced, sync_mode=False),
        )

    async def get_block_record_by_height(self, height):
        return await self.chain.get_block_record_by_height(height)

    async def get_coin_record_by_name(self, n):
        return await self.chain.get_coin_record_by_name(n)

    async def get_puzzle_and_solution(self, n, h):
        return await self.chain.get_puzzle_and_solution(n, h)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "generation", ["batch-cash", "batch-stable-resale"], indirect=True
)
async def test_independent_quote_from_node_to_matched_offer(
    generation,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    p = await prepare_all_cash_reserve(generation)
    node = LocalReadNode(p)
    ac = Program.to(1)
    origins = await p["cl"].get_coin_records_by_puzzle_hash(
        ac.get_tree_hash(), include_spent_coins=False
    )
    origin = next(r.coin for r in origins if r.coin.amount > 1)
    vault = Coin(origin.name(), SINGLETON_LAUNCHER_HASH, uint64(1)).name()
    pub = bytes(p["holder"]["key"].get_g1())
    from hashlib import sha256

    inner = puzzle_for_vault_inner(
        vault, pub, 1, bytes32(sha256(b"\x01" + pub).digest()), p["pool"].launcher_id
    )
    conditions, launcher_spend = launch_conditions_and_coinsol(
        origin, inner, [], uint64(1)
    )
    conditions.append(Program.to([51, ac.get_tree_hash(), int(origin.amount) - 1]))
    assert (
        await p["cl"].push_tx(
            SpendBundle(
                [make_spend(origin, ac, Program.to(conditions)), launcher_spend],
                G2Element(),
            )
        )
    )[0] == MempoolInclusionStatus.SUCCESS
    await p["sim"].farm_block()
    src = Source(
        p["pool"].launcher_id,
        vault,
        p["asset"],
        p["cash"].name(),
        generation["issue"].eve_coin.name(),
    )

    def now():
        return int(p["sim"].timestamp)

    args = dict(
        clock=now,
        vault_inner=inner,
        pool_coin=p["k"]["pool"].coin.name(),
        registry_coin=p["k"]["registry_tip"].coin.name(),
    )

    def get():
        return node_quote(node, src, 100000, **args)

    doc, height = await get()
    q = doc["quote"]
    assert (int(q["grossMojos"]), int(q["netMojos"])) == (p["gross"], p["parts"][0])
    assert doc == (await get())[0]
    assert q["destinationPuzzleHash"] == "0x" + puzzle_hash_for_p2_vault(vault).hex()
    path = tmp_path / "reserve-inputs.json"
    write_new(path, doc)
    with pytest.raises(FileExistsError):
        write_new(path, dict(forged=True))
    assert doc == json.loads(path.read_text()) and path.stat().st_mode & 0o777 == 0o600
    if p["pool"].config().pool_puzzle_version == 8:
        from contextlib import asynccontextmanager

        from scripts import read_cash_offer_inputs as cli

        @asynccontextmanager
        async def local(host, port, root, config):
            assert (
                host == "127.0.0.1"
                and int(port) == 18555
                and root == tmp_path
                and config["selected_network"] == "testnet11"
            )
            yield node

        async def with_sim_clock(node_, source, tender, **kwargs):
            return await node_quote(node_, source, tender, clock=now, **kwargs)

        monkeypatch.setattr(cli.FullNodeRpcClient, "create_as_context", local)
        monkeypatch.setattr(
            cli,
            "load_config",
            lambda root, filename: dict(
                selected_network="testnet11", full_node=dict(rpc_port=18555)
            ),
        )
        monkeypatch.setattr(cli, "node_quote", with_sim_clock)
        public = tmp_path / "public-vault-inner.hex"
        public.write_text(bytes(inner).hex())
        a = SimpleNamespace(
            chia_root=tmp_path,
            pool=src.pool,
            vault=vault,
            asset=src.asset,
            cash_coin=src.cash_coin,
            sgt_eve=src.sgt_eve,
            tender_mojos=100000,
            pool_coin=args["pool_coin"],
            registry_coin=args["registry_coin"],
            vault_inner=public,
            out=tmp_path / "cli-inputs.json",
        )
        readback = await cli.run(a)
        assert (
            readback["height"] == height
            and not readback["signed"]
            and not readback["submitted"]
            and json.loads(a.out.read_text()) == doc
        )
        with pytest.raises(FileExistsError):
            await cli.run(a)
    node.network = "mainnet"
    with pytest.raises(ValueError, match="Testnet11"):
        await get()
    node.network = "testnet11"
    node.synced = False
    with pytest.raises(ValueError, match="sync"):
        await get()
    node.synced = True
    with pytest.raises(ValueError, match="clock"):
        await node_quote(node, src, 100000, **dict(args, clock=lambda: now() + 7200))
    with pytest.raises(ValueError):
        await node_quote(node, replace(src, asset=bytes32.zeros), 100000, **args)
    with pytest.raises(ValueError, match="pool has moved"):
        await node_quote(node, src, 100000, **dict(args, pool_coin=src.vault))
    with pytest.raises(ValueError, match="registry has moved"):
        await node_quote(node, src, 100000, **dict(args, registry_coin=src.vault))
    with pytest.raises(ValueError):
        await node_quote(node, replace(src, pool=src.vault), 100000, **args)
    with pytest.raises(ValueError, match="public vault inner"):
        await node_quote(node, src, 100000, **dict(args, vault_inner=Program.to(1)))
    maker = signed_file(
        p["holder"],
        p["tender"],
        src.asset,
        int(q["netMojos"]),
        q["expiresAt"],
        puzzle_hash_for_p2_vault(vault),
    )
    original = maker.to_bech32()
    matched = match_offline(
        doc,
        original,
        expected_pool=src.pool,
        expected_vault=vault,
        now=now(),
        height=height,
    )
    b = Offer.from_bech32(matched.matched_offer.to_bech32()).to_valid_spend()
    assert bytes(b) == bytes(matched.bundle)
    assert maker.to_bech32() == original
    observed = {cs.coin.name(): bytes(cs) for cs in b.coin_spends}
    assert all(
        observed.get(cs.coin.name()) == bytes(cs)
        for cs in Offer.from_bech32(original)._bundle.coin_spends
    )
    assert await p["cl"].push_tx(b) == (MempoolInclusionStatus.SUCCESS, None)
    await p["sim"].farm_block()
    assert (await p["cl"].get_coin_record_by_name(src.cash_coin)).spent
    with pytest.raises(ValueError, match="pool has moved"):
        await get()
    with pytest.raises(ValueError, match="Cash coin is spent"):
        await node_quote(
            node, src, 100000, **dict(args, pool_coin=None, registry_coin=None)
        )
    if out := os.environ.get("CASH_NODE_QUOTE_EVIDENCE"):
        from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle

        dest = puzzle_hash_for_p2_vault(vault)
        ph = construct_cat_puzzle(CAT_MOD, src.asset, dest).get_tree_hash_precalc(dest)
        (payout,) = [
            c
            for c in b.additions()
            if c.puzzle_hash == ph and c.amount == int(q["netMojos"])
        ]
        rec = await p["cl"].get_coin_record_by_name(payout.name())
        assert rec and not rec.spent
        ver = p["pool"].config().pool_puzzle_version
        Path(out.format(version=ver)).write_text(
            json.dumps(
                dict(
                    environment="private Chia simulator, official Testnet11 domain",
                    version=ver,
                    testHeight=rec.confirmed_block_index,
                    tender=q["tenderMojos"],
                    net=q["netMojos"],
                    fee=q["feeMojos"],
                    originalOfferBytePreserved=True,
                    independentNodeReceipt="0x" + b.name().hex(),
                    payoutCoinId="0x" + payout.name().hex(),
                    websiteUsed=False,
                    hostedDBUsed=False,
                    siteBroadcasterUsed=False,
                    readerHasWalletOrSendMethods=False,
                    staleQuoteRejected=True,
                    existingOutputUnchanged=True,
                ),
                indent=2,
            )
            + "\n"
        )
