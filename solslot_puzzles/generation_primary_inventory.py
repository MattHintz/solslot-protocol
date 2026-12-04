"""Additive primary inventory: original direct delivery plus pool-only batching.

The immutable bindings are created at genesis, never taken from an order.
Historical AVAILABLE V3 and RESERVED V6 program bytes remain unchanged.
"""
from chia.types.blockchain_format.program import Program
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import singleton_struct
from solslot_puzzles.stripe_settlement_v1_driver import _mint_immutable_args

PAYMENT_MODULES = ('generation_primary_payment_v1.clsp',
    'generation_reward_custody_v1.clsp', 'generation_reward_epoch_v1.clsp',
    'generation_sgt_coin_v1.clsp', 'generation_reward_leaf_v1.clsp',
    'generation_sgt_vault_owner_v1.clsp', 'p2_vault.clsp')


def batch_bindings(*, generation, pool_id, sgt, statutes_id, treasury, oracle_pubkeys=(), pool_kernel_version=1):
    if sgt.generation != generation:
        raise ValueError('primary bindings require the same issued SGT generation')
    if type(pool_kernel_version) is not int or pool_kernel_version not in (1, 2, 4, 9, 10):
        raise ValueError('primary route requires an exact supported pool kernel')
    return Program.to([generation, singleton_struct(pool_id),
        load_puzzle('generation_pool_mainnet_reserve_sale_candidate.clsp' if pool_kernel_version==10 else 'generation_pool_reserve_sale_v5.clsp' if pool_kernel_version==9 else 'generation_pool_available_cash_v4.clsp' if pool_kernel_version==4 else f'generation_pool_v{pool_kernel_version}.clsp').get_tree_hash(), sgt.program(),
        singleton_struct(statutes_id), treasury,
        [load_puzzle(n).get_tree_hash() for n in PAYMENT_MODULES], list(oracle_pubkeys)])


def inventory_inner(terms, bindings):
    module = inventory_module(bindings, terms.inventory_version)
    return module.curry(module.get_tree_hash(),
        reservation_module(terms.inventory_version).get_tree_hash(),
        *_mint_immutable_args(terms), bindings)


def _inventory_inner_builder(bindings, inventory_version=4):
    """Derive fixed curry inputs once for a single validated mint invocation.

    The public helper above remains an independent reconstruction path. The
    closure is never retained between requests or shared across bindings.
    """
    module = inventory_module(bindings, inventory_version)
    module_hash = module.get_tree_hash()
    delegate_hash = reservation_module(inventory_version).get_tree_hash()

    def build(terms):
        return module.curry(module_hash, delegate_hash,
            *_mint_immutable_args(terms), bindings)

    return build


def reservation_module(inventory_version):
    if inventory_version==6: return load_puzzle('generation_primary_reserved_mainnet_v1.clsp')
    if inventory_version == 5:
        return load_puzzle('generation_primary_reserved_v1.clsp')
    if inventory_version != 4:
        raise ValueError('unsupported generation primary inventory version')
    return load_puzzle('mint_offer_delegate_v6.clsp')


def inventory_module(bindings, inventory_version=4):
    values = list(bindings.as_iter())
    if values and len(values) != 8:
        raise ValueError('primary bindings require the exact eight-field contract')
    joined = bool(values) and values[2].as_atom() == load_puzzle('generation_pool_mainnet_reserve_sale_candidate.clsp').get_tree_hash()
    if inventory_version == 6:
        if not joined: raise ValueError('This rehearsal requires the selected joined pool')
        return load_puzzle('generation_primary_inventory_mainnet_v1.clsp')
    if joined: raise ValueError('The joined pool requires version 6 inventory')
    restricted = bool(values) and values[2].as_atom() in tuple(load_puzzle(n).get_tree_hash() for n in ('generation_pool_v2.clsp','generation_pool_available_cash_v4.clsp','generation_pool_reserve_sale_v5.clsp'))
    if inventory_version == 5:
        # Only the explicitly rehearsed Sepolia pool has this private profile.
        if not values or values[2].as_atom() != load_puzzle('generation_pool_v2.clsp').get_tree_hash():
            raise ValueError('Sepolia generation inventory requires the approved pool bindings')
        return load_puzzle('generation_primary_inventory_v3.clsp')
    if inventory_version != 4:
        raise ValueError('unsupported generation primary inventory version')
    return load_puzzle('generation_primary_inventory_v2.clsp' if restricted else 'generation_primary_inventory_v1.clsp')
