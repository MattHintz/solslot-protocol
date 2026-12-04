"""Offline portability using the ordinary Chia Offer encoding and a separate bundle ID."""
from __future__ import annotations

import json
import stat
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location

from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.conditions import CreateCoin
from chia.wallet.trading.offer import OFFER_MOD_HASH, Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
import pytest


spec = spec_from_file_location("solslot_inspect_matched_offer", Path(__file__).resolve().parents[1] / "scripts" / "inspect_matched_offer.py")
inspector = module_from_spec(spec)
spec.loader.exec_module(inspector)


def native_example(requested: int = 17) -> Offer:
    puzzle = Program.to(1)
    coin = Coin(bytes32(b'a' * 32), puzzle.get_tree_hash(), uint64(19))
    payee = bytes32(b'b' * 32)
    payments = Offer.notarize_payments({None: [CreateCoin(payee, uint64(requested), [payee])]}, [coin])
    terms = [[51, OFFER_MOD_HASH, 17], [52, 2], *[a.to_program() for a in Offer.calculate_announcements(payments, {})]]
    spend = make_spend(coin, puzzle, Program.to(terms))
    return Offer(payments, WalletSpendBundle([spend], G2Element()), {})


def test_recover_native_bytes_without_host_or_wallet(tmp_path):
    offer = native_example()
    f = tmp_path / "complete.offer"
    f.write_text(offer.to_bech32() + "\n")
    known = offer.to_valid_spend()
    info, bundle = inspector.inspect_offer(f, known.name().hex())
    assert bundle == known and info["feeMojos"] == "2" and info["coinSpends"] == 2
    dest = tmp_path / "signed.json"
    inspector.write_new_transaction(dest, bundle)
    assert SpendBundle.from_json_dict(json.loads(dest.read_text())) == known
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        inspector.write_new_transaction(dest, bundle)


def test_other_id_incomplete_maker_or_surplus(tmp_path):
    f = tmp_path / "review.offer"
    f.write_text(native_example().to_bech32())
    with pytest.raises(ValueError, match="differs"):
        inspector.inspect_offer(f, "0x" + "ab" * 32)
    for value in (16, 18):
        f.write_text(native_example(value).to_bech32())
        with pytest.raises(ValueError, match="unmatched"):
            inspector.inspect_offer(f)


def test_export_exact_node_request_without_sending_or_overwriting(tmp_path, monkeypatch):
    import sys
    offer = native_example()
    expected = offer.to_valid_spend()
    signed = tmp_path / "complete.offer"
    signed.write_text(offer.to_bech32())
    request = tmp_path / "submit.json"
    argv = ["inspect", str(signed), "--write-node-request", str(request)]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as rejected:
        inspector.main()
    assert rejected.value.code == 2 and not request.exists()
    monkeypatch.setattr(sys, "argv", argv + ["--expect", expected.name().hex()])
    inspector.main()
    raw = request.read_bytes()
    payload = json.loads(raw)
    assert set(payload) == {"spend_bundle"}
    assert SpendBundle.from_json_dict(payload["spend_bundle"]) == expected
    assert stat.S_IMODE(request.stat().st_mode) == 0o600
    with pytest.raises(SystemExit) as existing:
        inspector.main()
    assert existing.value.code == 1 and request.read_bytes() == raw


def test_rejects_unknown_format_and_oversized_file(tmp_path):
    f = tmp_path / "invalid.offer"
    for contents in (b"", b"{}", b"x" * (inspector.MAX_TEXT_BYTES + 1)):
        f.write_bytes(contents)
        with pytest.raises(ValueError):
            inspector.inspect_offer(f)


def test_matching_preserves_both_original_requested_payment_lists():
    from solslot_puzzles.native_offer_file import aggregate_offers,read_native_offer
    a=native_example()
    b=native_example(16)
    second=Coin(bytes32(b'c'*32),b._bundle.coin_spends[0].coin.puzzle_hash,uint64(19))
    sp=b._bundle.coin_spends[0]
    # This test only exercises Offer assembly and serialization, not settlement.
    b=Offer(b.requested_payments,WalletSpendBundle([type(sp)(second,sp.puzzle_reveal,sp.solution)],G2Element()),{})
    amounts=lambda o: tuple((x.puzzle_hash,int(x.amount),x.nonce) for x in o.requested_payments[None])
    # Distinct requested nonces, as in two real original Offers.
    sample=b.requested_payments[None][0]
    b=Offer({None:[type(sample)(sample.puzzle_hash,sample.amount,memos=sample.memos,nonce=bytes32(b'd'*32))]},b._bundle,{})
    before=(amounts(a),amounts(b))
    result=aggregate_offers([a,b])
    assert (amounts(a),amounts(b))==before and len(result.requested_payments[None])==2
    assert amounts(read_native_offer(a.to_bech32()))==before[0]



def test_completed_gift_mode_requires_independent_id_and_rejects_paid_offer(tmp_path, monkeypatch):
    import sys
    offer = native_example()
    f = tmp_path / "paid.offer"; f.write_text(offer.to_bech32())
    r = tmp_path / "review.json"; r.write_text("{}")
    out = tmp_path / "private.json"
    args = ["inspect", str(f), "--gift-review", str(r), "--write-node-request", str(out)]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit) as no_expect:
        inspector.main()
    assert no_expect.value.code == 2 and not out.exists()
    monkeypatch.setattr(sys, "argv", args + ["--expect", offer.to_valid_spend().name().hex()])
    with pytest.raises(SystemExit) as payment:
        inspector.main()
    assert payment.value.code == 1 and not out.exists()
