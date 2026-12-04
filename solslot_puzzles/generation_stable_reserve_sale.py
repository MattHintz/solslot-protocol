"""Private, fresh-generation R1: buy a reserve deed with the generation's single admitted stable CAT.
Runs only on the permanently bound sale kernel; no network or private keys.
"""
from dataclasses import dataclass,replace
from chia.types.blockchain_format.program import Program
from chia.wallet.puzzles.singleton_top_layer_v1_1 import lineage_proof_for_coinsol
from solslot_puzzles.native_offer_file import aggregate_offers
from chia.wallet.trading.offer import Offer, NotarizedPayment, OFFER_MOD, OFFER_MOD_HASH
from chia_rs import G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles.generation_deed_custody import HeldSmartDeedTip
from solslot_puzzles.generation_statutes_settlement import GenerationStatutesSource
from solslot_puzzles.generation_reserve_claim import digest,custody_inner,fields
from solslot_puzzles.primary_purchase_v2_driver import smart_deed_singleton_driver,chia_cat_driver
from solslot_puzzles.vault_driver import puzzle_for_p2_vault
from solslot_puzzles.vault_v2_driver import build_vault_sols_swap_spend
from solslot_puzzles.sols_pool_v4 import inventory_root

@dataclass(frozen=True)
class StableReserveSale:
    bundle_for_wallet:SpendBundle
    operation:bytes32
    receive_authorization:object
    next_pool:object
    pool_tip:object
    buyer_deed:HeldSmartDeedTip
    amounts:tuple
    destinations:tuple
    matched_offer:Offer

def prepare_stable_reserve_sale(*,pool,pool_tip,inventory,deed,original,statutes,statutes_tip,registry,
                                registry_tip,collections,vault_tip,governance,governance_tip,expires,signature_data=b''):
    pool_tip.validate();vault_tip.validate();deed.validate()
    if pool.cash_asset is None or pool_tip.inner!=pool.inner() or pool_tip.launcher_id!=pool.launcher_id:
        raise ValueError('A confirmed pool for this exact cash generation is required')
    config=pool.config();policy=config.policy()
    if config.pool_puzzle_version not in (9,10):raise ValueError('No reserve sales on earlier generations')
    if policy.run(Program.to([b'RESERVE_SALE',b'STABLECOIN'])).as_int()!=1:
        raise ValueError('Stable reserve resale is closed')
    pool.economics.validate(inventory)
    rows=[r.as_program_value() for r in inventory]
    selected=[r for r in inventory if r.deed_launcher_id==deed.launcher_id and r.custody_coin_id==deed.coin.name()]
    if len(selected)!=1:raise ValueError('The exact reserve-held deed must be available')
    row=selected[0];collection,=(i for i in collections if i.collection_id==row.collection_id)
    collection.validate()
    if (not 0<expires<=min(row.valid_until,collection.valid_until) or collection.status!=1
            or row.nav_version!=collection.nav_version or deed.inner!=custody_inner(pool.launcher_id,row.deed_commitment)
            or row.deed_value_micro_usd%1000):
        raise ValueError('Fresh, exactly representable governed deed value required')
    asset=pool.cash_asset;dest_inner=puzzle_for_p2_vault(vault_tip.launcher_id); dest=dest_inner.get_tree_hash()
    drivers={asset:chia_cat_driver(asset),deed.launcher_id:smart_deed_singleton_driver(deed.launcher_id,deed.launcher_puzzle.get_tree_hash())}
    if original.driver_dict!=drivers or set(original.requested_payments)!={deed.launcher_id}:
        raise ValueError('Offer must use exactly the bound CAT and deed singleton')
    payments=original.requested_payments[deed.launcher_id]
    if len(payments)!=1 or (payments[0].puzzle_hash,payments[0].amount,payments[0].memos)!=(dest,1,[dest]):
        raise ValueError('Maker must request this deed at the eligible vault')
    pmt=payments[0]; view=statutes.economic_view();parameters=statutes.economic_parameters();n=row.deed_value_micro_usd//1000
    total=(n*parameters.exchange_fee_bps+9999)//10000
    company=min(total,(n*parameters.protocol_fee_bps+9999)//10000); rewards=total-company
    if original.get_offered_amounts()!={asset:n+total}:
        raise ValueError('Original tender does not match principal and governed fee')
    evidence=[[0,[]],view.parameters_root,view.collections_root,view.oracle_root,view.routes_root,
              view.liquidity_root,view.pauses_root,view.registry_version]
    op=digest([b'RESERVE_STABLE_SALE_V1',pool.generation,pool_tip.coin.name(),deed.coin.name(),deed.launcher_id,asset,
               dest,vault_tip.coin.name(),pmt.nonce,n,company,rewards,expires,digest(evidence)])
    source=GenerationStatutesSource(statutes,registry,registry_tip)
    s_inner,stat_sp,reg_sp=source.build(config=config,view=view,parameters=parameters,collections=collections,pauses=(),
        collection=collection,pause=None,coin=statutes_tip.coin,launcher=statutes_tip.launcher_id,
        lineage=lineage_proof_for_coinsol(statutes_tip.parent),consumer=pool_tip.coin.name(),operation=op)
    from solslot_puzzles.generation_vault import network_for_vault_module
    vault_mod,vargs=vault_tip.inner.uncurry()
    if vault_mod.get_tree_hash()!=config.vault_v2_mod_hash: raise ValueError('Vault domain differs from pool')
    network=network_for_vault_module(config.vault_v2_mod_hash)
    v=fields(vargs,9)
    vault=[vault_tip.launcher_id,vault_tip.coin.name(),v[1],v[2],v[3],v[4],v[5]]
    va=build_vault_sols_swap_spend(vault_coin=vault_tip.coin,vault_launcher_id=vault_tip.launcher_id,
        owner_pubkey=v[1].as_atom(),auth_type=v[2].as_int(),members_merkle_root=bytes32(v[3].as_atom()),
        pool_launcher_id=pool.launcher_id,identity_attest_root=bytes32(v[4].as_atom()),
        zkpassport_bridge_policy_hash=bytes32(v[5].as_atom()),operation_hash=op,pool_coin_id=pool_tip.coin.name(),
        pool_inner_puzzle_hash=pool_tip.inner.get_tree_hash(),quote_expires_at=expires,
        lineage_proof=lineage_proof_for_coinsol(vault_tip.parent),signature_data=signature_data,generation_vault=True,network=network)
    witness,gsp=guarded_swap_witness(pool=pool,pool_tip=pool_tip,collection_id=collection.collection_id,
        operation=op,governance=governance,governance_tip=governance_tip)
    params=[rows,deed.launcher_id,deed.coin.parent_coin_info,list(parameters.as_tuple()),collection.as_program_value(),
        evidence,vault,dest,expires,pmt.nonce,n,company,rewards,op,
        witness]
    sp=pool_tip.spend(Program.to([pool_tip.coin.name(),pool_tip.inner.get_tree_hash(),1,b'STABLE_FOR_RESERVE_DEED',params,policy,s_inner.get_tree_hash()]))
    release=deed.spend(Program.to([pool_tip.inner.get_tree_hash(),pool_tip.coin.name(),deed.coin.name(),deed.launcher_id,1,OFFER_MOD_HASH]))
    st=fields(config.statutes_config,12);dests=tuple(bytes32(st[i].as_atom()) for i in (7,9,11));amounts=(n,company,rewards)
    pay=[NotarizedPayment(d,uint64(a),[d],nonce=op) for a,d in zip(amounts,dests,strict=True) if a]
    taker=Offer({asset:pay},SpendBundle([sp,release,va,stat_sp,*reg_sp,gsp],G2Element()),drivers)
    both=aggregate_offers([original,taker])
    if any(both.arbitrage().values()):raise ValueError('Native offer does not balance')
    sb=both.to_valid_spend()
    next_records=tuple(r for r in inventory if r!=row); e=pool.economics.economics
    nxt=pool.with_economics(replace(pool.economics,inventory_root=inventory_root(next_records),state_version=pool.economics.state_version+1,
        economics=replace(e,deed_count=e.deed_count-1,inventory_nav_micro_usd=e.inventory_nav_micro_usd-n*1000,
                          treasury_assets_micro_usd=e.treasury_assets_micro_usd+n*1000)).validate(next_records))
    offer_tip=deed.advanced(release,OFFER_MOD)
    offer_sp,=(a for a in sb.coin_spends if a.coin==offer_tip.coin)
    return StableReserveSale(sb,op,va,nxt,pool_tip.advanced(sp,nxt.inner()),offer_tip.advanced(offer_sp,dest_inner),amounts,dests,both)

def guarded_swap_witness(*,pool,pool_tip,collection_id,operation,governance,governance_tip):
    """Bind the governance singleton to this one pool spend; no signers or fee keys."""
    if governance is None or governance_tip is None:raise ValueError('A current funding witness is required for this generation')
    if (not governance.reserve_status or governance.sgt.governance_launcher_id!=pool.governance_id
            or governance.sgt.generation!=pool.generation or governance_tip.launcher_id!=pool.governance_id
            or governance_tip.inner!=governance.inner()):
        raise ValueError('Confirmed compatible governance is required')
    governance_tip.validate()
    marker=governance.funded_key(collection_id)
    if marker in governance.closed.keys:raise ValueError('A funded collection cannot be sold at its old valuation')
    from solslot_puzzles.generation_registry import inner_solution
    gsp=governance_tip.spend(inner_solution('UNFUNDED_FOR_RESERVE_SALE',governance_tip.coin,
        [pool_tip.coin.name(),operation,collection_id,governance.closed.proof(marker)]))
    return [governance_tip.inner.get_tree_hash(),governance_tip.coin.name()],gsp
