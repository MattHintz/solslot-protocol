"""Match a signed SOLS Offer from public chain inputs without contacting a service.

The caller supplies the expected pool and vault from an independent source. Only
the two recognized, single-asset Testnet11 cash pools are supported.
"""
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources import files
import re

from chia.consensus.constants import replace_str_to_bytes
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD, construct_cat_puzzle
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import MOD as STANDARD_WALLET
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia_rs import Coin, CoinSpend, G2Element, MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature
from chia_rs.sized_bytes import bytes32
import yaml

from .generation_available_cash import compiled, kernel, prepare_cash_exit
from .generation_registry import singleton_struct
from .generation_reserve_claim import fields
from .generation_sols_tail import pool_token_tail_hash
from .generation_transactions import SingletonTip
from .native_offer_file import read_native_offer
from .vault_driver import puzzle_hash_for_p2_vault

SCHEMA = 'solslot.cash-offer-inputs.v2'
_COIN_FIELDS = ('poolCoin', 'poolInner', 'poolParentSpend', 'cashCoin', 'cashLineage', 'registryCoin', 'registryInner', 'registryParentSpend')
_QUOTE_FIELDS = ('quoteId', 'generationId', 'vaultLauncherId', 'poolCoinId', 'cashCoinId', 'registryCoinId',
                 'destinationPuzzleHash', 'assetId', 'solsAssetId', 'tenderMojos', 'grossMojos', 'netMojos', 'feeMojos', 'expiresAt')

def hx(value):
    return '0x' + value.hex()

def matching_inputs(terms, pool, cash, lineage, registry_tip):
    return {'schema':SCHEMA, 'network':'testnet11', 'poolLauncherId':hx(pool.launcher_id),
            'quote':{**{k:terms[k] for k in _QUOTE_FIELDS},
                     **({'networkFeeMojos':terms['networkFeeMojos']} if 'networkFeeMojos' in terms else {})},
            **{k:bytes(v).hex() for k,v in zip(_COIN_FIELDS,(pool.coin,pool.inner,pool.parent,cash,lineage,registry_tip.coin,registry_tip.inner,registry_tip.parent),strict=True)}}

def unpack(value, cls, limit):
    if (not isinstance(value,str) or not 0<len(value)<=2*limit or len(value)%2
            or re.fullmatch('[a-f0-9]+',value) is None):
        raise ValueError('Invalid native coin input')
    raw=bytes.fromhex(value)
    result=cls.from_bytes(raw)
    if bytes(result)!=raw:
        raise ValueError('Native input could not be reproduced exactly')
    return result

@dataclass(frozen=True)
class WalletNetworkFee:
    network_fee_mojos: int
    fee_coin_ids: tuple[bytes32, ...]
    change: Coin | None


def verify_cash_offer_network_fee(original, expected_network_fee_mojos=0, *, expected_change_puzzle_hash=None):
    """Inspect the signed maker side; the complete signature is checked at admission.

    The personal fee is explicitly authorized and comes from ordinary XCH wallet
    inputs. They must depend on the SOLS funding leg. XCH may produce exactly
    one wallet-signed change output (or none if the fee consumes all inputs).
    An independent change address may be supplied when the wallet displays it.
    A new change address alone is not proof anyone owns its key.
    """
    expected=expected_network_fee_mojos
    if type(expected) is not int or not 0<=expected<2**64:
        raise ValueError('Expected an exact unsigned 64-bit network fee in mojos')
    if expected_change_puzzle_hash is not None and not isinstance(expected_change_puzzle_hash,bytes32):
        raise ValueError('Invalid expected change puzzle hash')
    spends=original._bundle.coin_spends
    if original._bundle.aggregated_signature==G2Element() or not 0<len(spends)<=64:
        raise ValueError('Use the holder’s signed original Offer')
    offered=original.get_offered_coins()
    if len(offered)!=1 or None in offered:
        raise ValueError('Expected one offered SOLS CAT and no offered XCH')
    [(asset,outs)]=offered.items()
    offered_parents={coin.parent_coin_info for coin in outs}
    settlement_ph=construct_cat_puzzle(CAT_MOD,asset,OFFER_MOD_HASH).get_tree_hash_precalc(OFFER_MOD_HASH)
    if not offered_parents or any(coin.puzzle_hash!=settlement_ph for coin in outs):
        raise ValueError('Expected original SOLS CAT settlement outputs')
    remaining=int(DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM)
    native={}; direct={}; announced={}; assertions={}; fees=0; change=[]; expected_cat_inputs=set()
    for spend in spends:
        cid=spend.coin.name()
        reveal=Program.from_bytes(bytes(spend.puzzle_reveal))
        if reveal.get_tree_hash()!=spend.coin.puzzle_hash:
            raise ValueError('Offer input does not match its puzzle')
        mod,args=reveal.uncurry()
        is_cat=mod==CAT_MOD
        if is_cat:
            if bytes32(list(args.as_iter())[1].as_atom())!=asset:
                raise ValueError('Unexpected asset in original Offer')
            expected_cat_inputs.add(cid)
        elif mod!=STANDARD_WALLET or not expected:
            raise ValueError('Unexpected native wallet spend for the approved fee')
        if remaining<=0: raise ValueError('Invalid maker spend cost')
        solution=Program.from_bytes(bytes(spend.solution))
        cost,result=reveal.run_with_cost(remaining,solution)
        remaining-=cost
        if not is_cat:
            value=list(solution.as_iter())
            if len(value)!=3 or value[0]!=Program.to([]):
                raise ValueError('Expected a delegated standard wallet fee spend')
            if cid in native: raise ValueError('Duplicate network fee input')
            native[cid]=spend.coin
            signing_key=list(args.as_iter())[0].as_atom()
            signing_hash=value[1].get_tree_hash()
        signed=False; direct[cid]=set(); assertions[cid]=set()
        for raw in result.as_iter():
            op=raw.first().as_int()
            if op not in (50,51,52,60,61,64): continue
            args_=list(raw.rest().as_iter())
            if op==60 and len(args_)==1:
                announced[sha256(bytes(cid)+args_[0].as_atom()).digest()]=cid
            elif op==61 and len(args_)==1:
                assertions[cid].add(args_[0].as_atom())
            elif op==64 and len(args_)==1:
                direct[cid].add(args_[0].as_atom())
            elif op==52:
                if is_cat or len(args_)!=1 or not 0<args_[0].as_int()<2**64:
                    raise ValueError('Invalid wallet RESERVE_FEE condition')
                fees+=args_[0].as_int()
            elif not is_cat and op==50:
                signed|=len(args_)==2 and args_[0].as_atom()==signing_key and args_[1].as_atom()==signing_hash
            elif not is_cat and op==51:
                if len(args_) not in (2,3) or not 0<args_[1].as_int()<2**64:
                    raise ValueError('Invalid native change output')
                change.append(Coin(cid,bytes32(args_[0].as_atom()),args_[1].as_int()))
        if not is_cat and not signed:
            raise ValueError('Network fee and wallet change must be signed by their funding wallet')
    if not offered_parents<=expected_cat_inputs:
        raise ValueError('Expected SOLS CAT funded settlement outputs')
    if len(change)>1 or (expected_change_puzzle_hash is not None and (not change or change[0].puzzle_hash!=expected_change_puzzle_hash)):
        raise ValueError('Native fee spend has an unexpected change destination')
    if any(coin.parent_coin_info in native for coin in native.values()):
        raise ValueError('Expected confirmed native fee inputs')
    delta=sum(int(c.amount) for c in native.values())-sum(int(c.amount) for c in change)
    if fees!=expected or delta!=expected or original.fees()!=expected:
        raise ValueError('Reserved and actual network fee must match your exact approved amount')
    # Each native spend must itself depend (possibly through sibling wallet
    # inputs) on the actual SOLS coin funding the maker side. Standard Chia
    # wallet tandem fees use a coin announcement; SDKs can assert the input.
    tied=set(offered_parents)
    for _ in range(len(spends)):
        grown=tied|{cid for cid in direct if direct[cid]&tied or
                    any(announced.get(a) in tied for a in assertions[cid])}
        if grown==tied: break
        tied=grown
    if not native.keys()<=tied:
        raise ValueError('Original native fee spend is not bound to the signed SOLS offer')
    return WalletNetworkFee(expected,tuple(sorted(native)),change[0] if change else None)

def match_offline(doc, original_text, *, expected_pool, expected_vault, now, height, expected_network_fee_mojos=0, expected_change_puzzle_hash=None):
    if (not isinstance(doc,dict) or set(doc)!={'schema','network','poolLauncherId','quote',*_COIN_FIELDS}
            or doc['schema']!=SCHEMA or doc['network']!='testnet11' or doc['poolLauncherId']!=hx(expected_pool)):
        raise ValueError('The network or reserve does not match the expected Testnet11 pool')
    q=doc['quote'];dest=puzzle_hash_for_p2_vault(expected_vault)
    if (not isinstance(q,dict) or set(q) not in (set(_QUOTE_FIELDS),{*_QUOTE_FIELDS,'networkFeeMojos'}) or not isinstance(q['quoteId'],str)
            or not re.fullmatch('0x[a-f0-9]{64}',q['quoteId']) or q['vaultLauncherId']!=hx(expected_vault)
            or q['destinationPuzzleHash']!=hx(dest)):
        raise ValueError('The receiving vault does not match the review')
    if 'networkFeeMojos' in q and (type(expected_network_fee_mojos) is not int
            or not 0<=expected_network_fee_mojos<2**64 or q['networkFeeMojos']!=str(expected_network_fee_mojos)):
        raise ValueError('The wallet network fee differs from the saved review')
    if (type(now) is not int or type(q['expiresAt']) is not int or not now<q['expiresAt']<=now+600
            or type(height) is not int or not 1<=height<2**32):
        raise ValueError('Check the quote deadline and the current Testnet11 height')
    inner=unpack(doc['poolInner'],Program,250_000)
    mod,args=inner.uncurry()
    if mod==kernel(): policy=compiled('generation_available_cash_policy_v1')
    elif mod==compiled('generation_pool_reserve_sale_v5'): policy=compiled('generation_reserve_sale_policy_v1')
    else: raise ValueError('Unrecognized cash reserve program')
    bound=fields(args,8);state=fields(bound[7],13);stat=fields(state[1],12)
    pool=SingletonTip(expected_pool,inner,unpack(doc['poolCoin'],Coin,72),unpack(doc['poolParentSpend'],CoinSpend,600_000))
    # The expected reserve's on-chain program binds the registry launcher. The caller cannot substitute an open registry.
    registry_id=bytes32(bound[2].rest().first().as_atom())
    if bound[2]!=singleton_struct(registry_id):
        raise ValueError('The reserve has no recognized governance registry')
    registry_tip=SingletonTip(registry_id,unpack(doc['registryInner'],Program,250_000),
                              unpack(doc['registryCoin'],Coin,72),unpack(doc['registryParentSpend'],CoinSpend,600_000))
    if q['registryCoinId']!=hx(registry_tip.coin.name()):
        raise ValueError('The governance state changed since this quote')
    cash=unpack(doc['cashCoin'],Coin,72);lineage=unpack(doc['cashLineage'],LineageProof,100)
    asset=bytes32(stat[10].as_atom());sols=pool_token_tail_hash(expected_pool)
    if (q['generationId']!=hx(bytes32(bound[1].as_atom())) or q['poolCoinId']!=hx(pool.coin.name()) or
            q['cashCoinId']!=hx(cash.name()) or stat[5].as_atom()!=sols or q['assetId']!=hx(asset) or
            q['solsAssetId']!=hx(sols) or asset in (sols,bytes32.zeros) or state[5].as_int()!=1 or state[12].as_int()<=1):
        raise ValueError('The quoted pool, assets or cash coin changed')
    if None in (lineage.parent_name,lineage.inner_puzzle_hash,lineage.amount):
        raise ValueError('Cash lineage is incomplete')
    ph=construct_cat_puzzle(CAT_MOD,asset,lineage.inner_puzzle_hash).get_tree_hash_precalc(lineage.inner_puzzle_hash)
    if Coin(lineage.parent_name,ph,lineage.amount).name()!=cash.parent_coin_info:
        raise ValueError('Cash lineage belongs to another parent')
    original=read_native_offer(original_text)
    if original._bundle.aggregated_signature==G2Element():
        raise ValueError('Use the holder’s signed Offer')
    verified_fee=verify_cash_offer_network_fee(original,expected_network_fee_mojos,expected_change_puzzle_hash=expected_change_puzzle_hash)
    order=prepare_cash_exit(pool=pool,cash=cash,cash_lineage=lineage,original=original,expires=q['expiresAt'],policy=policy,registry_tip=registry_tip)
    if (order.destination!=dest or (q['tenderMojos'],q['grossMojos'],q['netMojos'],q['feeMojos']) != tuple(
            str(n) for n in (order.tender,order.gross,order.amounts[0],sum(order.amounts[1:]))) or order.matched_offer.fees()!=verified_fee.network_fee_mojos):
        raise ValueError('The wallet Offer or fee differs from the quote')
    config=yaml.safe_load(files('chia.util').joinpath('initial-config.yaml').read_text())['network_overrides']['constants']['testnet11']
    constants=replace_str_to_bytes(DEFAULT_CONSTANTS,**config)
    flags=MEMPOOL_MODE | get_flags_for_height_and_constants(height,constants)
    cond,_,_=validate_clvm_and_signature(order.bundle,constants.MAX_BLOCK_COST_CLVM,constants,flags)
    if (int(cond.reserve_fee)!=verified_fee.network_fee_mojos or
            int(cond.removal_amount)-int(cond.addition_amount)!=verified_fee.network_fee_mojos):
        raise ValueError('Actual and reserved consensus network fees must match the signed wallet amount')
    if (not 0<cond.cost<=constants.MAX_BLOCK_COST_CLVM or cond.before_seconds_absolute is None
            or not now<int(cond.before_seconds_absolute)<=q['expiresAt'] or int(cond.seconds_absolute)>now
            or int(cond.height_absolute)>height or cond.before_height_absolute is not None and height>=int(cond.before_height_absolute)):
        raise ValueError('The completed transaction no longer matches its time or cost limits')
    # The receiving node still checks unspent inputs, lineage, relative locks and time.
    return order
