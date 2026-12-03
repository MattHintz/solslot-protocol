"""Reproduce a current-generation reverse exchange solely from verified native tips."""
from dataclasses import dataclass
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import lineage_proof_for_coinsol
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs import Coin, G2Element, SpendBundle
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_statutes_settlement import GenerationStatutesSource
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_registry import PauseScope
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST
from solslot_puzzles.sols_pool_v4 import prepare_sols_to_deed
from solslot_puzzles.sols_swap_v4_driver import prepare_vault_sols_buyer_offer,prepare_unsigned_sols_to_deed_swap
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_sols_v1 import puzzle_for_vault_sols_inner,puzzle_for_vault_sols_cat
from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
from solslot_puzzles.generation_reserve_claim import custody_inner


@dataclass(frozen=True)
class ReverseSpend:
    receipt: object
    candidate: object
    delivered: HeldSmartDeedTip
    change: Coin | None
    credit: tuple
    original_offer: object


def prepare(*,pool,pool_tip,statutes,statutes_tip,registry,registry_tip,collections,inventory,
            deed,edition,minted,offset,vault_tip,owner_key,payment_coin,payment_parent,now,expires,governance=None,governance_tip=None):
    pool_tip.validate();statutes_tip.validate();registry_tip.validate();deed.validate();vault_tip.validate()
    cfg=pool.config()
    if (cfg.pool_puzzle_version not in (6,7,8,9) or
        cfg.statutes_inner_mod_hash!=load_puzzle('generation_statutes_v1.clsp').get_tree_hash() or
        pool.generation!=registry.generation or statutes.generation!=registry.generation or
        pool.registry_id!=registry.launcher_id or statutes.registry_id!=registry.launcher_id or
        registry.pause_mask & PauseScope.NEW_OFFERS or pool_tip.inner!=pool.inner() or
        pool_tip.launcher_id!=pool.launcher_id or statutes_tip.inner!=statutes.inner() or
        statutes_tip.launcher_id!=statutes.launcher_id or registry_tip.inner!=registry.inner() or
        registry_tip.launcher_id!=registry.launcher_id):
        raise ValueError('Unsupported or paused exchange authority')
    pool.economics.validate(inventory)
    row,=(r for r in inventory if r.deed_launcher_id==deed.launcher_id)
    col,=(r for r in collections if r.collection_id==row.collection_id)
    if col.status!=1 or not col.valid_after<=now<expires<=min(now+600,col.valid_until):
        raise ValueError('No current governed price')
    terms=minted.terms;member=edition.rows[offset]
    if (edition.generation!=pool.generation or edition.collection!=row.collection_id or
        terms.deed_launcher_id!=deed.launcher_id or terms.deed_launcher_puzzle_hash!=cfg.deed_launcher_puzzle_hash or
        row.share_ppm!=member.share_ppm or deed_metadata_commitment(deed.launcher_id,member.sealed_par_mojos,
        edition.asset_class,edition.property_id,edition.collection,member.share_ppm)!=row.deed_commitment or
        deed.coin.name()!=row.custody_coin_id or deed.inner!=custody_inner(pool.launcher_id,row.deed_commitment)):
        raise ValueError('Expected the original issued deed in the reserve')
    mod,args=vault_tip.inner.uncurry();v=list(args.as_iter())
    from solslot_puzzles.vault_v2_driver import DEFAULT_IDENTITY_ATTEST_ROOT
    if (mod!=load_puzzle('vault_singleton_inner_generation_v1.clsp') or v[1].as_atom()!=owner_key or
        v[2].as_int()!=1 or v[5].as_atom()!=cfg.permanent_rules.zkpassport_policy_hash or v[7].as_atom()!=pool.launcher_id or v[4].as_atom() in (bytes(32),bytes(DEFAULT_IDENTITY_ATTEST_ROOT))):
        raise ValueError('A current verified generation BLS customer vault is required')
    cat=puzzle_for_vault_sols_cat(config=cfg,vault_launcher_id=vault_tip.launcher_id)
    parent=Program.from_bytes(bytes(payment_parent.puzzle_reveal))
    cmod,cargs=parent.uncurry();f=list(cargs.as_iter())
    if (payment_coin.puzzle_hash!=cat.get_tree_hash() or payment_coin.parent_coin_info!=payment_parent.coin.name()
        or parent.get_tree_hash()!=payment_parent.coin.puzzle_hash or cmod!=CAT_MOD or len(f)!=3
        or f[0].as_atom()!=CAT_MOD.get_tree_hash() or f[1].as_atom()!=cfg.permanent_rules.sols_tail_hash
        or payment_coin not in compute_additions_with_cost(payment_parent,max_cost=MAX_NATIVE_COST)[0]):
        raise ValueError('The payment is not this vault’s confirmed SOLS')
    dest=puzzle_for_p2_vault(vault_tip.launcher_id)
    receipt=prepare_sols_to_deed(pool_coin_id=pool_tip.coin.name(),state=pool.economics,inventory=inventory,
        deed_launcher_id=deed.launcher_id,collection=col,parameters=statutes.economic_parameters(),
        statutes_state=statutes.economic_view(),pause=None,vault_launcher_id=vault_tip.launcher_id,vault_coin_id=vault_tip.coin.name(),
        sols_payment_coin_id=payment_coin.name(),destination_p2_vault_hash=dest.get_tree_hash(),quote_expires_at=expires)
    original=prepare_vault_sols_buyer_offer(payment_coin=payment_coin,payment_lineage_proof=LineageProof(
        payment_parent.coin.parent_coin_info,f[2].get_tree_hash(),payment_parent.coin.amount),
        receipt=receipt,config=cfg,vault_launcher_id=vault_tip.launcher_id)
    witness=None
    if cfg.pool_puzzle_version==9:
        from solslot_puzzles.generation_stable_reserve_sale import guarded_swap_witness
        witness=guarded_swap_witness(pool=pool,pool_tip=pool_tip,collection_id=row.collection_id,operation=receipt.operation_hash,governance=governance,governance_tip=governance_tip)
    candidate=prepare_unsigned_sols_to_deed_swap(buyer_offer=original.offer,receipt=receipt,config=cfg,
        parameters=statutes.economic_parameters(),collection=col,pause=None,statutes_state=statutes.economic_view(),
        statutes_coin=statutes_tip.coin,statutes_launcher_id=statutes.launcher_id,statutes_lineage_proof=lineage_proof_for_coinsol(statutes_tip.parent),
        collections=collections,pauses=(),vault_coin=vault_tip.coin,vault_launcher_id=vault_tip.launcher_id,
        vault_lineage_proof=lineage_proof_for_coinsol(vault_tip.parent),vault_owner_pubkey=owner_key,vault_auth_type=1,
        vault_members_merkle_root=v[3].as_atom(),identity_attest_root=v[4].as_atom(),zkpassport_bridge_policy_hash=cfg.permanent_rules.zkpassport_policy_hash,
        pool_coin=pool_tip.coin,pool_lineage_proof=lineage_proof_for_coinsol(pool_tip.parent),custody_coin=deed.coin,
        custody_lineage_proof=lineage_proof_for_coinsol(deed.parent),quote_expires_at=expires,
        funding_witness=witness,statutes_source=GenerationStatutesSource(statutes,registry,registry_tip))
    dsp=candidate.coin_spends[candidate.spend_roles.index('deed_custody')]
    delivered=deed.advanced(dsp,dest)
    q=receipt.sols_to_deed_quote
    outputs=SpendBundle(candidate.coin_spends,G2Element()).additions()
    def unique(parent_id,ph,amount):
        coin,=(x for x in outputs if x.parent_coin_info==parent_id and x.puzzle_hash==ph and x.amount==amount)
        return coin
    change=(unique(payment_coin.name(),payment_coin.puzzle_hash,payment_coin.amount-q.buyer_total_sols_mojos)
            if q.buyer_total_sols_mojos<payment_coin.amount else None)
    settle=candidate.coin_spends[candidate.spend_roles.index('sols_settlement')].coin.name()
    from chia.wallet.cat_wallet.cat_utils import construct_cat_puzzle
    from chia.wallet.util.curry_and_treehash import curry_and_treehash,calculate_hash_of_quoted_mod_hash,shatree_atom
    def cat_ph(inner):
        return curry_and_treehash(calculate_hash_of_quoted_mod_hash(CAT_MOD.get_tree_hash()),shatree_atom(CAT_MOD.get_tree_hash()),
                                 shatree_atom(cfg.permanent_rules.sols_tail_hash),inner)
    credits=tuple(unique(settle,cat_ph(dest),amount) for dest,amount in (
        (cfg.reserve_puzzle_hash,q.principal_sols_mojos),
        (getattr(cfg,'company_revenue_puzzle_hash',None) or cfg.permanent_rules.protocol_treasury_puzzle_hash,q.fee_split.protocol_fee_sols_mojos),
        (cfg.sgt_rewards_puzzle_hash,q.fee_split.sgt_rewards_fee_sols_mojos)) if amount)
    return ReverseSpend(receipt,candidate,delivered,change,credits,original.offer)
