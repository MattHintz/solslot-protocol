"""Real Mainnet program/domain reserve settlement using private synthetic state."""
import pytest
from chia.types.mempool_inclusion_status import MempoolInclusionStatus as Status
from chia_rs import SpendBundle,AugSchemeMPL
from solslot_puzzles.generation_stable_reserve_sale import prepare_stable_reserve_sale
from tests.mainnet_generation_actions_fixture import mainnet_generation
from tests.mainnet_reserve_sale_fixture import prepare_sale_world,signed

@pytest.mark.asyncio
@pytest.mark.parametrize('mainnet_generation',['batch-mainnet-resale'],indirect=True)
async def test_mainnet_stable_reserve_sale_uses_existing_native_kernels(mainnet_generation):
    z=await prepare_sale_world(mainnet_generation)
    assert z['ctx']['pool'].config().pool_puzzle_version==10
    assert z['ctx']['governance'].kernel_revision==4
    sale=prepare_stable_reserve_sale(**z['ctx'])
    auth=signed([sale.receive_authorization],[z['key']])
    final=SpendBundle(sale.bundle_for_wallet.coin_spends,AugSchemeMPL.aggregate([sale.bundle_for_wallet.aggregated_signature,auth.aggregated_signature]))
    assert await z['cl'].push_tx(final)==(Status.SUCCESS,None)
    await z['sim'].farm_block()
    assert await z['unspent'](sale.buyer_deed.coin)
