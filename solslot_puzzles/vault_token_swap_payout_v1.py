"""Opt-in payout for a *new* verified SmartDeed swap. No change to prior coins."""
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_pool import GenerationPoolConfig
from solslot_puzzles.generation_sols_tail import pool_token_tail_hash
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST
from solslot_puzzles.vault_driver import DEFAULT_IDENTITY_ATTEST_ROOT
from solslot_puzzles.vault_token_transfers import token_receive_inner, token_output_hash

MODE = 'transferable_v1'


def swap_payout_inner(vault, config):
    """Never accept a caller-provided destination or another pool's lookalike token."""
    dest = token_receive_inner(vault)
    if not isinstance(config, GenerationPoolConfig) or config.pool_puzzle_version not in (6, 7):
        raise ValueError('requires a proven transferable-payout pool version')
    config.market_config
    config.statutes_config
    mod, args = vault.inner.uncurry(); p = list(args.as_iter())
    rules = config.permanent_rules
    if (mod.get_tree_hash() != config.vault_v2_mod_hash or rules.network_id != config.generation
            or rules.sols_tail_hash != pool_token_tail_hash(config.pool_launcher_id)
            or p[4].as_atom() in (bytes32.zeros,DEFAULT_IDENTITY_ATTEST_ROOT)
            or p[5].as_atom() != rules.zkpassport_policy_hash or p[7].as_atom() != config.pool_launcher_id):
        raise ValueError('transferable SOLS payout requires this pool and a verified BLS vault')
    return dest.get_tree_hash()


def payout_from_settlement(receipt,candidate):
    """Resolve the exact native CAT output of the canonical settlement puzzle."""
    role='sols_settlement'
    if candidate.direction != 'DEED_TO_SOLS' or candidate.spend_roles.count(role)!=1:
        raise ValueError('missing unique buyer settlement')
    spend=candidate.coin_spends[candidate.spend_roles.index(role)]
    p=Program.from_bytes(bytes(spend.puzzle_reveal))
    mod,args=p.uncurry();vals=list(args.as_iter())
    if (mod!=CAT_MOD or p.get_tree_hash()!=spend.coin.puzzle_hash or len(vals)!=3 or Program.to(vals)!=args
            or vals[0].as_atom()!=CAT_MOD.get_tree_hash() or vals[2].get_tree_hash()!=OFFER_MOD_HASH):
        raise ValueError('payout must come from standard CAT offer settlement')
    asset=bytes32(vals[1].as_atom())
    full=token_output_hash(receipt.counterparty_puzzle_hash,asset)
    outputs,_=compute_additions_with_cost(spend,max_cost=MAX_NATIVE_COST)
    paid=[c for c in outputs if c.parent_coin_info==spend.coin.name() and c.puzzle_hash==full
          and c.amount==receipt.deed_to_sols_quote.seller_sols_mojos]
    if len(outputs)!=1 or len(paid)!=1:
        raise ValueError('actual SOLS destination or amount differs from the selected review')
    return asset,paid[0]
