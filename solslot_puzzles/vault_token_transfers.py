"""Build user-signed fungible transfers. No secret, network I/O or server signature.

The receive address is the deposit inner, not the vault launcher or the
SmartDeed receiver. For a CAT2 the sending wallet applies the CAT outer.
Earlier pool-bound SOLS coins remain under their original rules.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import CoinSpend, make_spend
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, construct_cat_puzzle, unsigned_spend_bundle_for_spendable_cats
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia.wallet.util.curry_and_treehash import calculate_hash_of_quoted_mod_hash, curry_and_treehash
from chia_rs import Coin, G1Element, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST, SingletonTip
from solslot_puzzles.vault_driver import DEFAULT_IDENTITY_ATTEST_ROOT

TRANSFER_TAG = b'SOLSLOT_VAULT_TOKEN_SEND_V1'
MODULE_HASH = bytes32.from_hexstr('96ae04b0c208b257c55aef09c99215e6056e81b0e1bfaef3faa50b3b4db55c40')
SUPPORTED_VAULT_MODS = frozenset(bytes32.from_hexstr(h) for h in (
    'c55e91c53fe81e4838b2c89426a19f44ea8105703e80bd12a67a555f4cd44bc5',
    '104a7d0356d628b9073bf39f550a3b41163008381e2db3b8d2327ffe20216903',
    'c2b2e2f4a414daf1de018169f325fe5df2a2bf341b4824fb399908d7020dcbdc',
))
MAINNET_MODULE_HASH = bytes32.from_hexstr('d981c8722ca90c4607aa522b4f57fc40c4366dc5077a099c1636c1c533ea0995')
MAINNET_VAULT_MODS = frozenset((bytes32.from_hexstr('ae8e05a93d270ac44429a1d7e44cfc3c4e5c5a036c9ea33d1766ae81fbfe1a55'),))


def supported_vault_modules(network='testnet11'):
    if network == 'testnet11': return SUPPORTED_VAULT_MODS
    if network == 'mainnet': return MAINNET_VAULT_MODS
    raise ValueError('unsupported token network')


MAX_INPUTS = 16
UINT64 = 1 << 64
_TTL = 120


def _hash(value, name):
    if not isinstance(value, bytes) or len(value) != 32 or not any(value):
        raise ValueError(f'{name} must be a nonzero 32-byte hash')
    return bytes32(value)


def _amount(value, name, *, allow_zero=False):
    if type(value) is not int or not (0 if allow_zero else 1) <= value < UINT64:
        raise ValueError(f'{name} must be an unsigned integer in atomic units')
    return value


def _vault(vault, *, network="testnet11"):
    vault.validate()
    mod, args = vault.inner.uncurry()
    parts = list(args.as_iter())
    if (mod.get_tree_hash() not in supported_vault_modules(network) or len(parts) != 9
            or Program.to(parts) != args or parts[0] != singleton_struct(vault.launcher_id)):
        raise ValueError('unsupported vault generation for transferable token deposits')
    pub = parts[1].as_atom()
    if parts[2].as_atom() != b'\x01' or len(pub) != 48:
        raise ValueError('transferable deposit address requires a supported BLS vault')
    try:
        public = G1Element.from_bytes(pub)
    except ValueError as exc:
        raise ValueError('invalid native vault owner key') from exc
    if public == G1Element():
        raise ValueError('invalid empty native vault owner key')
    if (vault.parent.coin.name() == vault.launcher_id
            and parts[4].as_atom() != DEFAULT_IDENTITY_ATTEST_ROOT):
        raise ValueError('directly launched vault must start with an empty identity')
    if parts[3].as_atom() != Program.to(pub).get_tree_hash():
        raise ValueError('cannot issue a receive address without a verified owner membership path')
    return mod, parts


def token_receive_inner(vault: SingletonTip, *, network='testnet11') -> Program:
    _vault(vault, network=network)
    expected = MAINNET_MODULE_HASH if network == 'mainnet' else MODULE_HASH
    mod = load_puzzle('vault_token_owner_mainnet_v1.clsp' if network == 'mainnet' else 'vault_token_owner_v1.clsp')
    if mod.get_tree_hash() != expected:
        raise ValueError('token receiving puzzle integrity mismatch')
    return mod.curry(expected, singleton_struct(vault.launcher_id))


def token_full_puzzle(inner: Program, asset_id: bytes32 | None) -> Program:
    if asset_id is None:
        return inner
    return construct_cat_puzzle(CAT_MOD, _hash(asset_id, 'CAT asset ID'), inner)


def token_output_hash(inner_hash, asset_id):
    inner_hash = _hash(inner_hash, 'receiver')
    if asset_id is None:
        return inner_hash
    cat = CAT_MOD.get_tree_hash()
    return curry_and_treehash(calculate_hash_of_quoted_mod_hash(cat), Program.to(cat).get_tree_hash(),
                              Program.to(_hash(asset_id, 'CAT asset ID')).get_tree_hash(), inner_hash)


@dataclass(frozen=True)
class TokenInput:
    coin: Coin
    asset_id: bytes32 | None
    lineage: LineageProof | None = None

    def check(self, inner):
        if not isinstance(self.coin, Coin) or self.coin.amount == 0:
            raise ValueError('token input must be a nonempty native coin')
        if self.coin.puzzle_hash != token_output_hash(inner.get_tree_hash(), self.asset_id):
            raise ValueError('coin does not match this vault, asset and transferable deposit puzzle')
        if self.asset_id is None:
            if self.lineage is not None:
                raise ValueError('XCH has no CAT lineage')
        else:
            path = self.lineage
            if (not isinstance(path, LineageProof) or path.amount is None or path.parent_name is None
                    or path.inner_puzzle_hash is None or path.amount == 0):
                raise ValueError('CAT input requires original parent lineage')
            parent = Coin(path.parent_name, token_output_hash(path.inner_puzzle_hash, self.asset_id), path.amount)
            if parent.name() != self.coin.parent_coin_info:
                raise ValueError('CAT lineage belongs to a different parent or asset')


def token_input_from_parent(coin, asset_id, parent_spend):
    """A node reader supplies a confirmed coin and its spent parent. Reject an eve."""
    if not isinstance(parent_spend, CoinSpend) or parent_spend.coin.name() != coin.parent_coin_info:
        raise ValueError('input parent must match the exact coin')
    reveal = Program.from_bytes(bytes(parent_spend.puzzle_reveal))
    if reveal.get_tree_hash() != parent_spend.coin.puzzle_hash:
        raise ValueError('parent puzzle reveal does not match the confirmed parent')
    additions, _ = compute_additions_with_cost(parent_spend, max_cost=MAX_NATIVE_COST)
    if coin not in additions:
        raise ValueError('parent did not create the selected coin')
    if asset_id is None:
        return TokenInput(coin, None)
    asset_id = _hash(asset_id, 'CAT asset ID')
    cat, curried = reveal.uncurry()
    args = list(curried.as_iter())
    if (cat != CAT_MOD or len(args) != 3 or Program.to(args) != curried
        or args[0].as_atom() != CAT_MOD.get_tree_hash() or args[1].as_atom() != asset_id):
        raise ValueError('parent must be a standard CAT of the selected asset')
    return TokenInput(coin, asset_id, LineageProof(parent_spend.coin.parent_coin_info,
        args[2].get_tree_hash(), parent_spend.coin.amount))


@dataclass(frozen=True)
class TokenTransfer:
    spend_bundle: SpendBundle
    operation_hash: bytes32
    successor: SingletonTip
    recipient_coin: Coin
    asset_change: int
    fee_change: int
    expires_at: int
    rows: tuple
    asset_change_coin: Coin | None
    fee_change_coin: Coin | None


def build_vault_token_send(*, vault: SingletonTip, inputs: Sequence[TokenInput], asset_id: bytes32 | None,
                          destination_inner_hash: bytes32, amount: int, fee_mojos: int, timestamp: int,
                          network: str = "testnet11") -> TokenTransfer:
    """Provide spendable sender inputs only. If paying a fee for a CAT, add XCH inputs.

    Transaction validity requires a confirmed unspent singleton and each confirmed
    coin, which the submitting node must check. The caller never supplies an
    output list, change address, alternate auth puzzle, signature, or fee wallet.
    """
    dest = _hash(destination_inner_hash, 'destination inner hash')
    if asset_id is not None:
        asset_id = _hash(asset_id, 'CAT asset ID')
    _amount(amount, 'amount')
    _amount(fee_mojos, 'network fee', allow_zero=True)
    if type(timestamp) is not int or not 119 < timestamp < UINT64 - _TTL:
        raise ValueError('timestamp outside native send window')
    token_inner = token_receive_inner(vault, network=network)
    mod, params = _vault(vault, network=network)
    own = token_inner.get_tree_hash()
    if dest == own:
        raise ValueError('destination is the same transferable vault address')
    if not 0 < len(inputs) <= MAX_INPUTS or not all(isinstance(i, TokenInput) for i in inputs):
        raise ValueError('select 1–16 native token/fee inputs')
    inputs = sorted(inputs, key=lambda i: i.coin.name())
    ids = {i.coin.name() for i in inputs}
    if len(ids) != len(inputs) or vault.coin.name() in ids:
        raise ValueError('duplicate or shared native inputs')
    for i in inputs:
        i.check(token_inner)
        if i.asset_id != asset_id and not (asset_id is not None and i.asset_id is None and fee_mojos):
            raise ValueError('only reviewed asset and necessary XCH fee inputs may be included')
    payment = [i for i in inputs if i.asset_id == asset_id]
    fee_inputs = [i for i in inputs if asset_id is not None and i.asset_id is None]
    payment_total = sum(int(i.coin.amount) for i in payment)
    asset_change = payment_total - amount - (fee_mojos if asset_id is None else 0)
    fee_change = sum(int(i.coin.amount) for i in fee_inputs) - (fee_mojos if asset_id is not None else 0)
    if not payment or not 0 <= asset_change < UINT64 or not 0 <= fee_change < UINT64:
        raise ValueError('insufficient transferable balance or change outside the native range')
    rows = []
    for i in inputs:
        outputs = []
        fee = 0
        if i == payment[0]:
            outputs.append([dest, amount])
            if asset_change:
                outputs.append([own, asset_change])
            if asset_id is None:
                fee = fee_mojos
        if fee_inputs and i == fee_inputs[0]:
            fee = fee_mojos
            if fee_change:
                outputs.append([own, fee_change])
        rows.append([i.coin.name(), i.asset_id or b'', int(i.coin.amount), outputs, fee])
    operation = Program.to([TRANSFER_TAG, vault.launcher_id, vault.coin.name(), timestamp, rows]).get_tree_hash()
    # Existing verified owner and exact original inner are both reproduced on-chain.
    # A single-member proof is the proper (0 . ()) pair. No key or root changes.
    vault_spend = vault.spend(Program.to([vault.coin.name(), vault.inner.get_tree_hash(), 1, b'k',
                [mod.get_tree_hash(), params[1], 1, params[3], [0], timestamp, b'']]))
    natives = []
    ring = []
    for index, i in enumerate(inputs):
        solution = Program.to([mod.get_tree_hash(), params[1:], vault.coin.parent_coin_info, timestamp, rows, index])
        if i.asset_id is None:
            natives.append(make_spend(i.coin, token_inner, solution))
        else:
            ring.append(SpendableCAT(i.coin, i.asset_id, token_inner, solution, lineage_proof=i.lineage))
    cats = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, ring).coin_spends if ring else []
    spends = [vault_spend, *natives, *cats]
    result = SpendBundle(spends, G2Element())
    def output(i, receiver, value):
        return Coin(i.coin.name(), token_output_hash(receiver, i.asset_id), uint64(value))
    recipient = output(payment[0], dest, amount)
    change = output(payment[0], own, asset_change) if asset_change else None
    fee_return = output(fee_inputs[0], own, fee_change) if fee_change else None
    successor = vault.advanced(vault_spend, vault.inner)
    actual = []
    for spend in spends:
        additions, _ = compute_additions_with_cost(spend, max_cost=MAX_NATIVE_COST)
        actual.extend(additions)
    expected = [c for c in (successor.coin, recipient, change, fee_return) if c is not None]
    if sorted(c.name() for c in actual) != sorted(c.name() for c in expected):
        raise ValueError('native outputs do not equal the reviewed receiver, change and same-state vault')
    return TokenTransfer(result, operation, successor, recipient, asset_change, fee_change,
                         timestamp + _TTL, tuple(rows), change, fee_return)
