"""Bounded decoding of original and fully matched standard Chia Offers."""
from chia_rs.sized_bytes import bytes32


def _bounded_native_offer_bundle(encoded):
    """Reuse legacy bounded compression before any submitted puzzle executes."""
    import zlib
    from chia.util.bech32m import bech32_decode,convertbits
    from chia.wallet.util.puzzle_compression import LATEST_VERSION,zdict_for_version
    from chia.wallet.wallet_spend_bundle import WalletSpendBundle
    from solslot_puzzles.generation_batch_orders import MAX_ORDER_BYTES
    if not isinstance(encoded,str) or not 16<=len(encoded)<=2_000_000:raise ValueError('SOLS_OFFER_SIZE_INVALID')
    prefix,data=bech32_decode(encoded,max_length=2_000_000)
    if prefix!='offer' or data is None:raise ValueError('SOLS_OFFER_ENCODING_INVALID')
    converted=convertbits(data,5,8,False)
    if converted is None:raise ValueError('SOLS_OFFER_PADDING_INVALID')
    wire=bytes(converted)
    if len(wire)<4:raise ValueError('SOLS_OFFER_ENCODING_INVALID')
    version=int.from_bytes(wire[:2],'big');count=int.from_bytes(wire[:4],'big')
    if version==0 and 1<count<=65:raw=wire
    else:
        if version>LATEST_VERSION:raise ValueError('SOLS_OFFER_COMPRESSION_UNSUPPORTED')
        try:
            decoder=zlib.decompressobj(zdict=zdict_for_version(version))
            raw=decoder.decompress(wire[2:],MAX_ORDER_BYTES+1)
        except zlib.error as exc:raise ValueError('SOLS_OFFER_COMPRESSION_INVALID') from exc
        if len(raw)>MAX_ORDER_BYTES or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('SOLS_OFFER_COMPRESSION_LIMIT')
    if not 4<=len(raw)<=MAX_ORDER_BYTES or not 1<int.from_bytes(raw[:4],'big')<=65:
        raise ValueError('SOLS_OFFER_SPEND_LIMIT')
    bundle=WalletSpendBundle.from_bytes(raw)
    if bytes(bundle)!=raw:raise ValueError('SOLS_OFFER_SERIALIZATION_CHANGED')
    return bundle


def read_native_offer(encoded, *, single_request=True):
    """A paid order must carry requested payment(s); never infer a gift or a match."""
    from chia.wallet.trading.offer import Offer
    bundle=_bounded_native_offer_bundle(encoded)
    dummy=[spend for spend in bundle.coin_spends if spend.coin.parent_coin_info==bytes32.zeros]
    if not dummy or (single_request and len(dummy)!=1) or any(s.coin.amount!=0 for s in dummy):raise ValueError('SOLS_OFFER_REQUEST_CARRIER_INVALID')
    return Offer.from_bytes(bytes(bundle))

def aggregate_offers(offers):
    """Give Chia its own payment lists. Matching must never mutate a maker's offer."""
    from chia.wallet.trading.offer import Offer
    copies = [Offer({key:list(payments) for key,payments in offer.requested_payments.items()},
                    offer._bundle, dict(offer.driver_dict)) for offer in offers]
    return Offer.aggregate(copies)
