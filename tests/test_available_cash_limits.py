"""The cash proof must never present a quote for uncommitted funds it lacks."""
import pytest
from solslot_puzzles.generation_available_cash import accounting
from solslot_puzzles.generation_reserve_claim import split

@pytest.mark.parametrize('changed',[dict(assets=861300001),dict(assets=0),dict(total=1),dict(reserve=90001),
                                     dict(tender=0),dict(tender=90001),dict(cash=287099),dict(assets=-1),
                                     dict(tender=True),dict(assets=2**64)])
def test_refuse_ineligible_or_underfunded_full_offer(changed):
    base=dict(assets=861300000,total=90001,reserve=1,tender=30000,cash=861300)
    with pytest.raises(ValueError):
        accounting(**dict(base,**changed))

@pytest.mark.parametrize('amount',[0,True,-1,2**64,0.5,'870000'])
def test_invalid_funded_claim(amount):
    with pytest.raises(ValueError):split(amount)
