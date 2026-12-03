"""Compare the same native funded governance trace with and without per-request record reuse."""
from dataclasses import asdict
import json,os
from pathlib import Path
import pytest
from solslot_api.holder_reserve_collect import FundingReader
from solslot_puzzles.generation_reserve_funding_reader import read_confirmed_reserve_claims
from tests.test_cash_generation_lineage_private import generation,prepare_mixed_reserve
from test_holder_cash_http import Node

@pytest.mark.asyncio
@pytest.mark.parametrize('generation',['batch-cash'],indirect=True)
async def test_funding_replay_input_reads(generation):
    p=await prepare_mixed_reserve(generation)
    class Measured(Node):
        coin_reads=0
        puzzles=0
        async def get_coin_record_by_name_primary(self,*a):
            self.coin_reads+=1
            return await super().get_coin_record_by_name_primary(*a)
        async def get_puzzle_and_solution_primary(self,*a):
            self.puzzles+=1
            return await super().get_puzzle_and_solution_primary(*a)
    class EveryRead(FundingReader):
        # Equivalent to the old adapter: a full node coin lookup for every read.
        async def get_coin_record_by_name(self,identity):
            self.records.pop(identity,None)
            return await super().get_coin_record_by_name(identity)
    result={}; prior=None
    for tag,ctor in [('uncached',EveryRead),('requestScoped',FundingReader)]:
        node=Measured(p); c=ctor(node,int(node.sim.block_height))
        claims=await read_confirmed_reserve_claims(chain=c,initial=p['initial_governance'],expected_tip=generation['gov_coin'].coin,
            pool=p['cr'].after,inventory=p['cr'].inventory,limit=513)
        assert claims and (prior is None or prior==claims)
        prior=claims
        result[tag]={'coinRecords':node.coin_reads,'puzzleSolutions':node.puzzles,'claims':len(claims)}
    old,new=result.values()
    assert new['coinRecords']<old['coinRecords'] and new['puzzleSolutions']==old['puzzleSolutions']
    result['scope']='Same native governance lineage, same simulator peak, and byte-identical funded claims. Counts exclude the independent final tip/input recheck.'
    if dst:=os.environ.get('FUNDING_REPLAY_READ_COUNTS'):Path(dst).write_text(json.dumps(result,indent=2)+'\n')
