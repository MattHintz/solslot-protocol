"""Check actual original SpendSim offers. No chain, database, newly signed file or wallet."""

from hashlib import sha256
import json
from pathlib import Path
import socket
import sqlite3

import pytest
from chia.wallet.trading.offer import Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import G2Element

from solslot_puzzles.inspect_sols_offers import inspect_group, main
from solslot_puzzles.native_offer_file import read_native_offer

DIR = Path(__file__).parent / "fixtures/offline_sols_buyers"
G = "0x" + "01" * 32
SOL = "0xa46dc89470200522289af0fd00305367219e690a2c576c5906a2e0a4d306b0bb"
CAT = "0x7eb1a648686f30b33453eb709d2feaf77661727348c84914adf388e8d349836d"


def review(paths, *, asset="txch", target=303000, **other):
    return inspect_group(
        paths,
        **{
            **dict(generation=G, sols_asset=SOL, payment_asset=asset, target=target),
            **other,
        },
    )


def files(lane):
    return [DIR / f"{lane}-{i}.offer" for i in range(2)]


@pytest.mark.parametrize("lane,asset", [("txch", "txch"), ("cat", CAT)])
@pytest.mark.parametrize(
    "target,covered,remaining",
    [(303000, True, 0), (333000, True, 0), (333001, False, 1)],
)
def test_group_real_originals_offline(
    monkeypatch, lane, asset, target, covered, remaining
):
    def unavailable(*a, **kw):
        raise AssertionError("The review must not use network or database access")

    monkeypatch.setattr(socket.socket, "connect", unavailable)
    monkeypatch.setattr(sqlite3, "connect", unavailable)
    fs = files(lane)
    fingerprints = [sha256(f.read_bytes()).hexdigest() for f in fs]
    r = review(fs, asset=asset, target=target)
    assert (r["cashThresholdMet"], r["remainingAtomic"]) == (covered, str(remaining))
    assert not any(
        r[k]
        for k in (
            "inputsRechecked",
            "settlementReady",
            "inventoryChecked",
            "governedRouteChecked",
            "livePriceChecked",
        )
    )
    assert r["offeredAtomic"] == "333000" and r["requestedSolsAtomic"] == "900900"
    assert [v["offeredAtomic"] for v in r["orders"]] == ["111000", "222000"]
    assert [v["requestedSolsAtomic"] for v in r["orders"]] == ["300300", "600600"]
    assert (
        fingerprints
        == [v["originalFileSha256"] for v in r["orders"]]
        == [sha256(f.read_bytes()).hexdigest() for f in fs]
    )
    assert all(v["verifiedBlsConditions"] > 0 for v in r["orders"])
    assert (
        r["groupCommitment"]
        != review(list(reversed(fs)), asset=asset, target=target)["groupCommitment"]
    )


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "too_many",
        "duplicate",
        "mixed",
        "wrong_sols",
        "wrong_tender",
        "ticker",
        "zero",
        "zero_price",
        "oversize_price",
    ],
)
def test_refuses_invalid_files_context_or_mixed_assets(case):
    fs = files("txch")
    opts = {}
    if case == "missing":
        fs = []
    if case == "too_many":
        fs = fs * 17
    if case == "duplicate":
        fs = [fs[0], fs[0]]
    if case == "mixed":
        fs[1] = files("cat")[1]
    if case == "wrong_sols":
        opts["sols_asset"] = "0x" + "a8" * 32
    if case == "wrong_tender":
        opts["asset"] = CAT
    if case == "ticker":
        opts["asset"] = "USDC"
    if case == "zero":
        opts["generation"] = "0x" + "00" * 32
    if case == "zero_price":
        opts["target"] = 0
    if case == "oversize_price":
        opts["target"] = 2**64
    with pytest.raises(ValueError):
        review(fs, **opts)


def test_invalid_signature_never_returns_group(tmp_path):
    original = read_native_offer(files("txch")[0].read_text())
    changed = Offer(
        original.requested_payments,
        WalletSpendBundle(original._bundle.coin_spends, G2Element()),
        original.driver_dict,
    )
    path = tmp_path / "changed.offer"
    path.write_text(changed.to_bech32())
    with pytest.raises(ValueError, match="BLS signature"):
        review([path])


def test_cli_returns_local_json_or_a_clean_error(tmp_path, capsys):
    args = [
        "--generation",
        G,
        "--sols-asset",
        SOL,
        "--payment-asset",
        "txch",
        "--target-atomic",
        "303000",
    ]
    assert main(args + list(map(str, files("txch")))) == 0
    report = json.loads(capsys.readouterr().out)
    assert (
        report["scope"] == "OFFLINE_REVIEW_ONLY" and report["settlementReady"] is False
    )
    bad = tmp_path / "broken.offer"
    bad.write_text("no wallet")
    assert main(args + [str(bad)]) == 2
    failure = capsys.readouterr()
    assert failure.out == "" and "Offer review failed" in failure.err
