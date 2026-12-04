import copy
import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from solslot_puzzles.genesis_signing import (
    genesis_admin_enrollment_typed_data as legacy,
    mainnet_genesis_admin_enrollment_typed_data as enrollment,
)

def h(n):
    return '0x' + ('%02x' % n)*32

def sample():
    a = Account.create()
    return a, dict(ceremony_id=h(1), slot=1, wallet=a.address, nonce=h(2),
                   expires_at=2000000000, chain_id=8453, generation_id=h(3), release_hash=h(4))

@pytest.mark.parametrize('field,value', [
    ('slot',0),('slot',True),('slot',4),('expires_at',1<<64),('expires_at',-1),
    ('release_hash',h(0)),('generation_id',h(0)),('chain_id',11155111),('chain_id',84532),
    ('nonce',h(0)),('ceremony_id',h(0)),
])
def test_reject_incomplete(field,value):
    _, args = sample()
    with pytest.raises(ValueError):
        enrollment(**{**args,field:value})

@pytest.mark.parametrize('slot',[1,2,3])
def test_only_selected_invitation_can_be_verified(slot):
    a,args=sample(); args['slot']=slot
    data=enrollment(**args)
    encode=lambda x: encode_typed_data(full_message=x)
    signature=a.sign_message(encode(data)).signature
    assert Account.recover_message(encode(data),signature=signature)==a.address
    for section,field,value in [
        ('message','wallet',Account.create().address),('message','slot',slot%3+1),
        ('message','nonce',h(7)),('message','expiresAt',2000000001),('message','network','testnet11'),
        ('message','chiaGenesisChallenge',h(77)),('message','releaseHash',h(9)),
        ('message','ceremonyId',h(10)),('domain','salt',h(11)),('domain','chainId',84532),
    ]:
        mutated=copy.deepcopy(data);mutated[section][field]=value
        assert Account.recover_message(encode(mutated),signature=signature)!=a.address
    testnet=legacy(**{k:v for k,v in args.items() if k!='release_hash'})
    assert testnet['message']['network']=='testnet11'
    assert Account.recover_message(encode(testnet),signature=signature)!=a.address

def test_chain_selected_by_release_is_signed():
    a,args=sample()
    eth=enrollment(**{**args,"chain_id":1})
    base=enrollment(**{**args,"chain_id":8453})
    sig=a.sign_message(encode_typed_data(full_message=eth)).signature
    assert Account.recover_message(encode_typed_data(full_message=eth),signature=sig)==a.address
    assert Account.recover_message(encode_typed_data(full_message=base),signature=sig)!=a.address
