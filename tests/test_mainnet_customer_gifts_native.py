"""Mainnet transfer construction reuses the exact confirmed two-holder algorithm."""
import pytest
from copy import deepcopy
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.generation_vault_migration import verified_deed_transfer_spends, verified_deed_transfer, review_verified_deed_transfer
from solslot_puzzles.testing import holder_resale_fixture as fx


@pytest.mark.asyncio
async def test_mainnet_verified_gift_consensus_and_domain_binding(monkeypatch):
    monkeypatch.setattr(fx,'DEFAULT_CONSTANTS',DEFAULT_CONSTANTS)
    async with fx.verified_sale_fixture(network='mainnet') as (sim,client,vaults,deed,keys,_):
        kwargs=dict(generation=fx.b32(17),sender=vaults[0],recipient=vaults[1],deed=deed,timestamp=int(sim.timestamp),network='mainnet')
        spends,target,operation=verified_deed_transfer_spends(**kwargs)
        complete,typed=verified_deed_transfer(**kwargs)
        assert tuple(complete.spends)==tuple(spends)
        assert typed['sender']['domain']['chainId']==1
        assert typed=={k:v for k,v in review_verified_deed_transfer(**kwargs).items() if k!='operationHash'}
        from solslot_puzzles.verified_gift_file import inspect_verified_gift
        from chia.wallet.trading.offer import Offer
        from chia.wallet.wallet_spend_bundle import WalletSpendBundle
        from solslot_puzzles.vault_driver import puzzle_for_p2_vault
        def hx(x):return '0x'+bytes(x).hex()
        def wire(s):
            return dict(coinId=hx(s.coin.name()),coin=dict(parentCoinInfo=hx(s.coin.parent_coin_info),
                puzzleHash=hx(s.coin.puzzle_hash),amount=str(s.coin.amount)),
                puzzleReveal=hx(s.puzzle_reveal),solution=hx(s.solution))
        args=[list(v.inner.uncurry()[1].as_iter()) for v in vaults]
        q=dict(network='mainnet',action='VERIFIED_DEED_GIFT',operationHash=hx(operation),priceMojos='0',networkFeeMojos='0',
            timestamp=int(sim.timestamp),expiresAt=int(sim.timestamp)+120,deedId=hx(deed.launcher_id),
            mintLauncherId=hx(deed.mint_launcher_id),deedCoinId=hx(deed.coin.name()),
            bridgePolicyHash=hx(args[0][5].as_atom()),poolLauncherId=hx(args[0][7].as_atom()),
            destinationInnerPuzzleHash=hx(puzzle_for_p2_vault(vaults[1].launcher_id).get_tree_hash()),
            destinationDeedCoinId=hx(complete.successors[2].coin.name()))
        for i,side in enumerate(('sender','recipient')):
            q.update({side+'VaultId':hx(vaults[i].launcher_id),side+'VaultCoinId':hx(vaults[i].coin.name()),
                side+'Owner':hx(bytes(keys[i].get_g1())),side+'IdentityRoot':hx(args[i][4].as_atom())})
        saved=dict(id=hx(operation),role='sender',summary=q,wallet_request=dict(action='VERIFIED_DEED_GIFT',
            network='mainnet',role='sender',review_id=hx(operation),coin_spends=[wire(spends[0])],all_spends=[wire(s) for s in spends]))
        signed=fx.signed(spends,keys)
        encoded=Offer.from_spend_bundle(WalletSpendBundle.from_bytes(bytes(signed))).to_bech32()
        info,decoded=inspect_verified_gift(encoded,saved,hx(signed.name()),network='mainnet')
        assert info['network']=='mainnet' and bytes(decoded)==bytes(signed)
        with pytest.raises(ValueError,match='explicitly selected network'):
            inspect_verified_gift(encoded,saved,hx(signed.name()))
        forged=deepcopy(saved);forged['summary']['network']=forged['wallet_request']['network']='testnet11'
        with pytest.raises(ValueError,match='Unsupported holder gift vault program'):
            inspect_verified_gift(encoded,forged,hx(signed.name()))
        with pytest.raises(ValueError,match='explicitly reviewed Chia network'):
            inspect_verified_gift(encoded,saved,hx(signed.name()),network='other')
        with pytest.raises(ValueError,match='reviewed vault program'):
            verified_deed_transfer_spends(**{**kwargs,'network':'testnet11'})
        assert await client.push_tx(signed)==(MempoolInclusionStatus.SUCCESS,None)
        await sim.farm_block()
        assert (await client.get_coin_record_by_name(deed.coin.name())).spent
