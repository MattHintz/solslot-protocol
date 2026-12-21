"""Independent additive release pin. Existing genesis inventories remain unchanged."""
from hashlib import sha256
from pathlib import Path

from chia.types.blockchain_format.program import Program
from chia.wallet.puzzles import load_clvm

from solslot_puzzles import PUZZLE_FILENAMES
from solslot_puzzles.generation_inventory import GENERATION_PUZZLE_FILENAMES
from solslot_puzzles.vault_token_transfers import MODULE_HASH


def test_new_receive_puzzle_matches_independent_compilation_and_frozen_bytes(tmp_path):
    puzzles = Path(__file__).resolve().parents[1] / 'solslot_puzzles'
    name = 'vault_token_owner_v1.clsp'
    output = tmp_path / (name + '.hex')
    assert name not in PUZZLE_FILENAMES and name not in GENERATION_PUZZLE_FILENAMES
    load_clvm.compile_clvm(puzzles/name,output,search_paths=[puzzles,Path(load_clvm.__file__).parent])
    clean = bytes.fromhex(output.read_text().strip())
    assert clean == bytes.fromhex((puzzles/(name+'.hex')).read_text().strip())
    assert sha256(clean).hexdigest() == '10c211d47c576c053549ebb58c081bc877fe546b3d8ef29203cb1367928ee80f'
    assert Program.from_bytes(clean).get_tree_hash() == MODULE_HASH
    assert MODULE_HASH.hex() == '96ae04b0c208b257c55aef09c99215e6056e81b0e1bfaef3faa50b3b4db55c40'
