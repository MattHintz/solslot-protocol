"""A signed genesis identifies the entire pair of programs, preserving historical payment bytes."""
from dataclasses import replace

from chia.types.blockchain_format.program import Program
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD_HASH
from chia.wallet.util.compute_additions import compute_additions_with_cost
from chia_rs.sized_bytes import bytes32
import pytest

from solslot_puzzles.generation_economic_reader import decode_initial_economic_inner
from solslot_puzzles.payment_artifacts_v3 import build_evm_test_usd_purchase_artifact_v3
from solslot_puzzles.sepolia_primary_payment import USDC_TEST_ASSETS
from solslot_puzzles.stripe_settlement_v1_driver import InventoryReservationV1, build_inventory_reservation_spend
from solslot_puzzles.vault_driver import puzzle_hash_for_p2_vault
from tests.test_generation_mint_inventory_reuse import inventory


@pytest.mark.parametrize('chain', [84532,11155111])
def test_ordinary_mint_commits_a_separate_source_profile(inventory,chain):
    historical, base = inventory
    mint = replace(historical,inventory_version=5)
    edition = replace(base,rows=tuple(replace(r,base_usd_minor=49,share_ppm=500_000) for r in base.rows[:2]))
    vault = bytes32(bytes([7])*32)
    args = dict(generation=mint.generation, registry_id=mint.registry_id, governance_id=mint.governance_id, launcher_id=mint.launcher_id)
    assert decode_initial_economic_inner(historical.inner(),**args).inventory_version==4
    assert decode_initial_economic_inner(mint.inner(),**args).inventory_version==5
    for item in mint.inventories(edition):
        terms = item.terms
        a = build_evm_test_usd_purchase_artifact_v3(network='testnet11',chain_id=chain,token_asset_id=USDC_TEST_ASSETS[chain],
            base_usd_amount_minor=49,technology_fee_bps=terms.technology_fee_bps,collection_id=terms.collection_id,
            deed_launcher_id=terms.deed_launcher_id,metadata_root=terms.metadata_root,metadata_anchor_id=terms.metadata_anchor_id,
            share_ppm=terms.share_ppm,protocol_treasury_puzzle_hash=terms.protocol_treasury_puzzle_hash,
            vault_launcher_id=vault,vault_p2_puzzle_hash=puzzle_hash_for_p2_vault(vault),zkpassport_root=base.metadata_root,
            authorization_nonce=base.preview_hash,authorization_expires_at=1700000600,quote_expires_at=1700000300)
        assert a.rail_amount==500_000 and a.rail_asset_decimals==6
        launch = item.launcher_spend.coin
        def reserve(artifact):
            return build_inventory_reservation_spend(available_coin=item.coin,terms=terms,
                deed_singleton_struct=Program.to((SINGLETON_MOD_HASH,(terms.deed_launcher_id,launch.puzzle_hash))),
                lineage_proof=LineageProof(launch.parent_coin_info,amount=launch.amount),
                reservation=InventoryReservationV1(artifact,artifact.quote_expires_at),signer_indices=(0,1))
        built=reserve(a)
        add,_=compute_additions_with_cost(built.spend,max_cost=11_000_000_000)
        assert built.reserved_coin in add
        for crossing in (replace(a,rail_asset_id=USDC_TEST_ASSETS[84532 if chain==11155111 else 11155111]),
                         replace(a,rail_chain_id=8453),replace(a,rail_chain_id=1)):
            with pytest.raises(ValueError,match='Circle test USDC'):
                reserve(crossing)
