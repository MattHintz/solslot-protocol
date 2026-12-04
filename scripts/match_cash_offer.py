"""Match an original signed SOLS Offer with reserve inputs, entirely offline."""
import argparse,json,os,time
from pathlib import Path
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.cash_offer_inputs import match_offline
from solslot_puzzles.native_offer_file import read_native_offer

def bounded(path):
    with path.open('rb') as f: data=f.read(2_000_001)
    if len(data)>2_000_000: raise ValueError('Input file exceeds the supported size')
    return data.decode('ascii')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inputs',type=Path);p.add_argument('original_offer',type=Path)
    p.add_argument('--pool',required=True,help='known Testnet11 reserve launcher ID')
    p.add_argument('--vault',required=True,help='your verified receiving vault launcher ID')
    p.add_argument('--height',required=True,type=int,help='current synced Testnet11 node height')
    p.add_argument('--network-fee-mojos',type=int,default=0,help='exact miner fee you approved in the original wallet offer (default 0)')
    p.add_argument('--change-puzzle-hash',help='optional expected wallet change destination from your own wallet')
    p.add_argument('--out',required=True,type=Path,help='a new file for the fully matched Offer')
    a=p.parse_args()
    try:
        inputs=json.loads(bounded(a.inputs))
        result=match_offline(inputs,bounded(a.original_offer).strip(),
            expected_pool=bytes32.from_hexstr(a.pool),expected_vault=bytes32.from_hexstr(a.vault),now=int(time.time()),height=a.height,expected_network_fee_mojos=a.network_fee_mojos,
            expected_change_puzzle_hash=bytes32.from_hexstr(a.change_puzzle_hash) if a.change_puzzle_hash else None)
        encoded=result.matched_offer.to_bech32()
        if bytes(read_native_offer(encoded,single_request=False).to_valid_spend())!=bytes(result.bundle):
            raise ValueError('The matched file does not reproduce the reviewed transaction')
        asset=bytes32.from_hexstr(inputs['quote']['assetId'])
        dest=construct_cat_puzzle(CAT_MOD,asset,result.destination).get_tree_hash_precalc(result.destination)
        payouts=[coin for coin in result.bundle.additions() if coin.puzzle_hash==dest and coin.amount==result.amounts[0]]
        if len(payouts)!=1:
            raise ValueError('Could not identify the expected payout to your vault')
        with os.fdopen(os.open(a.out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as out:out.write(encoded+'\n')
    except (ValueError,KeyError,TypeError,OSError,RuntimeError,AssertionError) as exc:
        p.exit(1,f'Could not match this Offer: {exc}\n')
    print(json.dumps({'spendBundleId':'0x'+result.bundle.name().hex(),'tenderMojos':str(result.tender),
        'assetId':inputs['quote']['assetId'],'recipientVault':inputs['quote']['vaultLauncherId'],
        'expectedPayoutCoinId':'0x'+payouts[0].name().hex(),'netPayoutMojos':str(result.amounts[0]),
        'networkFeeMojos':str(a.network_fee_mojos),'submitted':False},indent=2))

if __name__=='__main__':main()
