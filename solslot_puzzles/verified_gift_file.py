"""Offline validation of one completed gift against a separately saved wallet review.

A signed file cannot prove that a coin ever existed or was confirmed. The current
issuer registry, ID bridge ancestry, external payment records and inclusion all need
separate evidence. No RPC endpoint, explorer, test-window exception or signer is used.
"""

from __future__ import annotations

import hashlib
import re

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
from chia_rs import (
    Coin,
    AugSchemeMPL,
    G1Element,
    G2Element,
    MEMPOOL_MODE,
    ENABLE_KECCAK_OPS_OUTSIDE_GUARD,
    ENABLE_SECP_OPS,
    validate_clvm_and_signature,
)
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.native_offer_file import _bounded_native_offer_bundle
from solslot_puzzles.protocol_config_driver import NETWORK_ID_TESTNET11
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
from solslot_puzzles.vault_driver import (
    DEFAULT_IDENTITY_ATTEST_ROOT,
    eip712_typed_data_for_vault_spend,
    signing_message_for_vault_spend,
    verify_evm_signature,
    puzzle_for_p2_vault,
)


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _id(value, length=32):
    _check(
        isinstance(value, str)
        and re.fullmatch(r"(0x)?[0-9a-fA-F]{%d}" % (2 * length), value),
        "The saved review contains an invalid identifier.",
    )
    raw = bytes.fromhex(value.removeprefix("0x"))
    _check(any(raw), "The saved review contains an empty identifier.")
    return bytes32(raw) if length == 32 else raw


def _fields(value, n):
    a = list(value.as_iter())
    _check(len(a) == n and Program.to(a) == value, "Unexpected native transfer fields.")
    return a


def _check_wallet_spend(w, sp):
    c = w["coin"]
    _check(
        c["amount"] == "1"
        and _id(c["parentCoinInfo"]) == sp.coin.parent_coin_info
        and _id(c["puzzleHash"]) == sp.coin.puzzle_hash
        and _id(w["coinId"]) == sp.coin.name()
        and w["puzzleReveal"] == "0x" + bytes(sp.puzzle_reveal).hex()
        and w["solution"] == "0x" + bytes(sp.solution).hex(),
        "The native spend differs from the saved wallet review.",
    )


def inspect_verified_gift(encoded: str, review: dict, expected: str, *, network="testnet11"):
    """Return the original signed bundle only after program, two-party and signature checks."""
    _check(network in ("testnet11", "mainnet"), "Select an explicitly reviewed Chia network.")
    domain = MAINNET_GENESIS_CHALLENGE if network == "mainnet" else NETWORK_ID_TESTNET11
    modules = (load_puzzle("vault_singleton_inner_generation_mainnet_v1.clsp"),) if network == "mainnet" else (
        load_puzzle("vault_singleton_inner_generation_v1.clsp"), load_puzzle("vault_holder_resale_v1.clsp"))
    bundle = _bounded_native_offer_bundle(encoded)
    try:
        _check(
            bundle.name() == _id(expected),
            "The transaction ID differs from the separately reviewed ID.",
        )
        xs = list(bundle.coin_spends)
        _check(
            len(xs) == 3
            and len({s.coin.name() for s in xs}) == 3
            and all(
                s.coin.amount == 1 and s.coin.parent_coin_info != bytes32.zeros
                for s in xs
            ),
            "A completed gift requires exactly two vaults and one deed, without payment or funding.",
        )
        q = review["summary"]
        req = review["wallet_request"]
        role = review["role"]
        _check(
            role in ("sender", "recipient")
            and req["role"] == role
            and req["network"] == q["network"] == network
            and req["action"] == q["action"] == "VERIFIED_DEED_GIFT"
            and req["review_id"] == review["id"] == q["operationHash"]
            and q["priceMojos"] == q["networkFeeMojos"] == "0",
            "Select the original no-price transfer review for the explicitly selected network.",
        )
        _check(
            len(req["all_spends"]) == 3 and len(req["coin_spends"]) == 1,
            "The saved review must contain all three native spends.",
        )
        ts = q["timestamp"]
        _check(
            type(ts) is int
            and 0 < ts < 2**64 - 120
            and type(q["expiresAt"]) is int
            and q["expiresAt"] == ts + 120,
            "The saved gift deadline is invalid.",
        )
        module = None
        ids = [_id(q[label + "VaultId"]) for label in ("sender", "recipient")]
        sides = ("sender", "recipient")
        types = [q.get(side + "AuthType", "chia_bls") for side in sides]
        _check(
            all(t in ("chia_bls", "evm") for t in types), "Unsupported holder wallet."
        )
        owners = []
        for i, side in enumerate(sides):
            if types[i] == "evm":
                from eth_keys import keys as evm_keys

                public = _id(q[side + "PublicKey"], 33)
                _check(
                    evm_keys.PublicKey.from_compressed_bytes(
                        public
                    ).to_canonical_address()
                    == _id(q[side + "Owner"], 20),
                    "The EVM owner differs from the reviewed vault key.",
                )
            else:
                public = _id(q[side + "Owner"], 48)
                _check(
                    _id(q.get(side + "PublicKey", q[side + "Owner"]), 48) == public,
                    "The BLS owner differs from the reviewed vault key.",
                )
            owners.append(public)
        _check(
            ids[0] != ids[1] and owners[0] != owners[1],
            "The two reviewed holders must be distinct.",
        )
        deed = _id(q["deedId"])
        mint = _id(q["mintLauncherId"])
        _check(
            len(set([*ids, deed, mint])) == 4,
            "The vaults, mint and deed must be distinct.",
        )
        inner = []
        args = []
        solutions = []
        target = puzzle_for_p2_vault(ids[1])
        before = puzzle_for_p2_vault(ids[0])
        launcher = load_puzzle("singleton_launcher_with_did.clsp").curry(
            singleton_struct(mint)
        )
        deed_structure = Program.to(
            (SINGLETON_MOD.get_tree_hash(), (deed, launcher.get_tree_hash()))
        )
        for i, s in enumerate(xs):
            full = Program.from_bytes(bytes(s.puzzle_reveal))
            m, a = full.uncurry()
            st, puz = _fields(a, 2)
            _check(
                full.get_tree_hash() == s.coin.puzzle_hash
                and m == SINGLETON_MOD
                and st == (singleton_struct(ids[i]) if i < 2 else deed_structure),
                "Unrecognized singleton, vault or issuer on the reviewed deed.",
            )
            _, amount, sol = _fields(Program.from_bytes(bytes(s.solution)), 3)
            _check(amount == Program.to(1), "The gift requires one whole deed.")
            solutions.append(sol)
            inner.append(puz)
            if i < 2:
                label = ("sender", "recipient")[i]
                vm, vargs = puz.uncurry()
                if i == 0:
                    _check(
                        vm
                        in modules,
                        "Unsupported holder gift vault program.",
                    )
                    module = vm
                vals = _fields(vargs, 9)
                args.append(vals)
                root = _id(q[label + "IdentityRoot"])
                _check(
                    vm == module
                    and vals[0] == st
                    and vals[1].as_atom() == owners[i]
                    and vals[2] == Program.to(3 if types[i] == "evm" else 1)
                    and root != DEFAULT_IDENTITY_ATTEST_ROOT
                    and vals[4].as_atom() == root
                    and vals[5].as_atom() == _id(q["bridgePolicyHash"])
                    and vals[7].as_atom() == _id(q["poolLauncherId"])
                    and s.coin.name() == _id(q[label + "VaultCoinId"]),
                    "The reviewed vault, owner key or identity policy differs from its native spend.",
                )
            else:
                _check(
                    puz == before and s.coin.name() == _id(q["deedCoinId"]),
                    "The original deed is not held by the reviewed sender.",
                )
        _check(
            args[0][5:] == args[1][5:],
            "The two vaults use different eligibility policies.",
        )
        snd, rcv, dd = [s.coin for s in xs]
        target_ph = target.get_tree_hash()
        child_ph = SINGLETON_MOD.curry(deed_structure, target).get_tree_hash()
        delivered = Coin(dd.name(), child_ph, uint64(1)).name()
        _check(
            target_ph == _id(q["destinationInnerPuzzleHash"])
            and delivered == _id(q["destinationDeedCoinId"]),
            "The recipient or deed successor differs from the review.",
        )
        commit = Program.to(
            [
                b"GEN_VERIFIED_DEED_TRANSFER_V1",
                args[0][7],
                snd.puzzle_hash,
                snd.name(),
                deed,
                dd.name(),
                rcv.puzzle_hash,
                rcv.name(),
                target_ph,
                ts,
            ]
        ).get_tree_hash()
        _check(
            commit == _id(q["operationHash"]),
            "The signed transfer commitment differs from the saved review.",
        )
        src, dst = [v.get_tree_hash() for v in inner[:2]]
        actions = [
            [
                snd.name(),
                src,
                1,
                b"m",
                [
                    deed,
                    dd.name(),
                    ts,
                    b"",
                    module.get_tree_hash(),
                    [*args[1][:5], dst, rcv.name()],
                ],
            ],
            [
                rcv.name(),
                dst,
                1,
                b"t",
                [snd.puzzle_hash, snd.name(), deed, dd.name(), ts, b""],
            ],
            [src, snd.name(), deed, before.get_tree_hash(), 1, target_ph, dd.name()],
        ]
        # The stored unsigned review has both signature slots empty. A secp holder
        # supplies the compact signature in that one slot. Verify the bytes both
        # before and after that change against independently reconstructed actions.
        reviewer = sides.index(role)
        for i, act in enumerate(actions):
            s = xs[i]
            outer = _fields(Program.from_bytes(bytes(s.solution)), 3)
            template = make_spend(
                s.coin,
                Program.from_bytes(bytes(s.puzzle_reveal)),
                Program.to([outer[0], outer[1], act]),
            )
            _check_wallet_spend(req["all_spends"][i], template)
            if i == reviewer:
                _check_wallet_spend(req["coin_spends"][0], template)
            if i > 1 or types[i] != "evm":
                continue
            action = b"m" if i == 0 else b"t"
            vals = _fields(solutions[i], 5)
            native_args = _fields(vals[4], 6)
            slot = 3 if i == 0 else 5
            sig = native_args[slot].as_atom()
            _check(
                len(sig) == 64
                and verify_evm_signature(
                    owners[i],
                    signing_message_for_vault_spend(action, commit, s.coin.name(), network=network),
                    sig,
                ),
                "The EVM owner did not sign this exact native gift.",
            )
            act[4][slot] = sig
            if i == reviewer:
                _check(
                    req.get("typed_data")
                    == eip712_typed_data_for_vault_spend(action, commit, s.coin.name(), network=network),
                    "The saved wallet message differs from its signed native action.",
                )
        if types[reviewer] != "evm":
            _check(req.get("typed_data") is None, "The review requires the BLS wallet.")
        _check(
            solutions == [Program.to(x) for x in actions],
            "The payload has a different action, holder or destination.",
        )
        # Validate the entire aggregate (including invariants/announcements and message matching).
        cons, _, _ = validate_clvm_and_signature(
            bundle,
            2_000_000_000,
            DEFAULT_CONSTANTS.replace(AGG_SIG_ME_ADDITIONAL_DATA=domain),
            MEMPOOL_MODE | ENABLE_KECCAK_OPS_OUTSIDE_GUARD | ENABLE_SECP_OPS,
        )
        _check(
            cons.removal_amount == cons.addition_amount == 3
            and cons.reserve_fee == 0
            and cons.before_seconds_absolute == ts + 120
            and not cons.agg_sig_unsafe,
            "Invalid fee, deadline or native signature.",
        )
        bidx = [i for i, t in enumerate(types) if t == "chia_bls"]
        _check(
            AugSchemeMPL.aggregate_verify(
                [G1Element.from_bytes(owners[i]) for i in bidx],
                [
                    bytes(commit)
                    + bytes(xs[i].coin.name())
                    + bytes(domain)
                    for i in bidx
                ],
                bundle.aggregated_signature,
            )
            if bidx
            else bundle.aggregated_signature == G2Element(),
            "Both exact owner signatures for the selected network are required.",
        )
        results = {s.coin_id: s for s in cons.spends}
        for i, coin in enumerate([snd, rcv, dd]):
            s = results[coin.name()]
            _check(
                [(p, a) for p, a, _ in s.create_coin]
                == [(child_ph if i == 2 else coin.puzzle_hash, 1)]
                and [(bytes(k), msg) for k, msg in s.agg_sig_me]
                == (
                    [(owners[i], bytes(commit))]
                    if i < 2 and types[i] == "chia_bls"
                    else []
                ),
                "The aggregate has the wrong signer or creates a different successor.",
            )
        return dict(
            network=network,
            purpose="completed-verified-holder-gift",
            spendBundleId="0x" + bundle.name().hex(),
            reviewId="0x" + commit.hex(),
            senderVaultId="0x" + ids[0].hex(),
            recipientVaultId="0x" + ids[1].hex(),
            deedId="0x" + deed.hex(),
            deliveredDeedCoinId="0x" + delivered.hex(),
            expiresAt=ts + 120,
            offerTextSha256=hashlib.sha256(encoded.encode("ascii")).hexdigest(),
            coinSpends=3,
            priceMojos="0",
            feeMojos="0",
            twoOwnerSignaturesVerified=True,
            chainStatus="Not checked. A node must independently establish the inputs, deadline and confirmation.",
        ), bundle
    except (KeyError, TypeError, AttributeError, IndexError, StopIteration) as exc:
        raise ValueError("Unrecognized saved transfer or native spend.") from exc
