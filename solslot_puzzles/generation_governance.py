"""Deterministic state/witness helpers for new-generation holder governance."""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256

from chia.types.blockchain_format.coin import Coin
from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_puzzles import load_puzzle
from solslot_puzzles.generation_registry import Component, singleton_struct
from solslot_puzzles.generation_sgt import SGTBindings
from solslot_puzzles.holdings import HoldingsTree, HoldingKind, SumNode, quorum

ADMIN_APPROVAL_SECONDS = 86_400
VOTING_SECONDS = 3_600
DEFAULT_MAINNET_VOTING_SECONDS = 72 * 60 * 60
MAX_VOTING_SECONDS = 30 * 24 * 60 * 60
MAX_UINT64 = (1 << 64) - 1
MINIMUM_SPONSORSHIP = 10_000
GOVERNANCE_KERNELS = {
    1: "generation_governance_v1.clsp",
    2: "mainnet_governance_v2.clsp",
    3: "mainnet_governance_v3.clsp",
    4: "mainnet_governance_reserve_status_candidate.clsp",
}


def governance_kernel_revision(kernel_hash: bytes32) -> int:
    """Identify a known governance kernel from the pinned registry."""
    for revision, filename in GOVERNANCE_KERNELS.items():
        if load_puzzle(filename).get_tree_hash() == kernel_hash:
            return revision
    raise ValueError("unrecognized governance kernel in the frozen registry")


class ProposalSet:
    """Sparse authenticated set matching generation_closed_set_v1.clib."""
    def __init__(self, keys=()):
        self.keys = frozenset(keys)
        self.empty = [sha256(b"\x01").digest()]
        for _ in range(256):
            self.empty.append(sha256(b"\x02" + self.empty[-1] * 2).digest())
        self.levels = [{int.from_bytes(k, "big"): sha256(b"\x01" + k).digest() for k in self.keys}]
        for height in range(256):
            prior = self.levels[-1]
            self.levels.append({k: sha256(b"\x02" + prior.get(k * 2, self.empty[height]) +
                                                   prior.get(k * 2 + 1, self.empty[height])).digest()
                                for k in {key // 2 for key in prior}})

    @property
    def root(self) -> bytes32:
        return bytes32(self.levels[256].get(0, self.empty[256]))

    def proof(self, key: bytes32) -> list[bytes]:
        value = int.from_bytes(key, "big")
        return [self.levels[level].get((value >> level) ^ 1, self.empty[level]) for level in range(256)]

    def add(self, key: bytes32) -> ProposalSet:
        if key in self.keys: raise ValueError("duplicate proposal receipt")
        return ProposalSet(self.keys | {key})

    def remove(self, key: bytes32) -> ProposalSet:
        if key not in self.keys: raise ValueError("unapproved or already executed action")
        return ProposalSet(self.keys - {key})


@dataclass(frozen=True)
class OpenProposal:
    proposal_id: bytes32
    bill: Program
    snapshot: SumNode
    ledger_sequence: int
    yes_weight: int
    clock_id: bytes32
    opened_at: int = 0
    voting_seconds: int | None = None

    def program(self) -> list:
        state = [self.proposal_id, self.bill, self.snapshot.program(), self.ledger_sequence,
                 self.yes_weight, self.clock_id, self.opened_at]
        if self.voting_seconds is not None:
            state.append(self.voting_seconds)
        return state

    @property
    def required_votes(self) -> int:
        return quorum(self.snapshot.eligible)

    @property
    def voting_closes_at(self) -> int | None:
        if not self.opened_at:
            return None
        duration = VOTING_SECONDS if self.voting_seconds is None else self.voting_seconds
        return self.opened_at + duration


@dataclass(frozen=True)
class Governance:
    sgt: SGTBindings
    registry_id: bytes32
    admin_id: bytes32
    mint_id: bytes32
    component_id: bytes32
    module_hash: bytes32
    version: int = 1
    compatibility: int = 1
    nonce: int = 0
    active: OpenProposal | None = None
    closed: ProposalSet | None = None
    approved: ProposalSet | None = None
    upgrade_reserved: bool = False
    kernel_revision: int = 1

    def __post_init__(self):
        if type(self.kernel_revision) is not int or self.kernel_revision not in GOVERNANCE_KERNELS:
            raise ValueError("unsupported governance kernel revision")
        if self.closed is None: object.__setattr__(self, "closed", ProposalSet())
        if self.approved is None: object.__setattr__(self, "approved", ProposalSet())

    @property
    def reserve_status(self):
        return self.kernel_revision == 4

    def funded_key(self, collection):
        return Program.to([b'SOLSLOT_FUNDED_COLLECTION_V1', self.sgt.generation, collection]).get_tree_hash()

    def bindings(self) -> list:
        return [singleton_struct(self.sgt.governance_launcher_id), singleton_struct(self.admin_id),
                singleton_struct(self.sgt.ledger_launcher_id), self.sgt.program(),
                load_puzzle("generation_sgt_coin_v1.clsp").get_tree_hash(),
                load_puzzle("generation_vote_clock_v1.clsp").get_tree_hash(), singleton_struct(self.mint_id)]

    def state(self) -> Program:
        return Program.to([self.bindings(), self.nonce, self.active.program() if self.active else [],
                           self.closed.root, self.approved.root, int(self.upgrade_reserved)])

    def inner(self) -> Program:
        mod = load_puzzle(self.kernel_filename)
        return mod.curry(mod.get_tree_hash(), self.sgt.generation, singleton_struct(self.registry_id),
                         self.component_id, self.module_hash, self.version, self.compatibility, self.state())

    @property
    def kernel_filename(self) -> str:
        return GOVERNANCE_KERNELS[self.kernel_revision]

    def component(self) -> Component:
        return Component(
            self.component_id, self.sgt.governance_launcher_id,
            load_puzzle(self.kernel_filename).get_tree_hash(), self.module_hash,
            self.version, self.compatibility,
        )

    def proposal_duration(self, voting_seconds: int | None = None) -> int | None:
        if self.kernel_revision == 1:
            if voting_seconds is not None:
                raise ValueError("this generation has a fixed one-hour voting period")
            return None
        if voting_seconds is None:
            return DEFAULT_MAINNET_VOTING_SECONDS
        if isinstance(voting_seconds, bool) or not isinstance(voting_seconds, int):
            raise ValueError("voting seconds must be an integer")
        if not DEFAULT_MAINNET_VOTING_SECONDS <= voting_seconds <= MAX_VOTING_SECONDS:
            raise ValueError("the voting period must be at least 72 hours and at most 30 days")
        return voting_seconds

    def proposal_commitment(self, bill: Program, root: SumNode, voting_seconds: int | None = None) -> bytes32:
        duration = self.proposal_duration(voting_seconds)
        if duration is None:
            fields = [b"HOLDER_PROPOSAL_V1", self.sgt.generation, self.nonce, bill, root.program()]
        else:
            fields = [b"HOLDER_PROPOSAL_V2", self.sgt.generation, self.nonce, bill, root.program(), duration]
        return Program.to(fields).get_tree_hash()

    def proposal_id(self, bill: Program, tree: HoldingsTree, *, voting_seconds: int | None = None) -> bytes32:
        return self.proposal_commitment(bill, tree.root, voting_seconds)

    def clock_puzzle(self, proposal: bytes32) -> Program:
        return load_puzzle("generation_vote_clock_v1.clsp").curry(
            self.sgt.generation, singleton_struct(self.sgt.governance_launcher_id), proposal)

    def opened(self, coin: Coin, bill: Program, tree: HoldingsTree, sequence: int,
               sponsor_coin_ids: list[bytes32], *, voting_seconds: int | None = None) -> tuple[Governance, Coin]:
        if self.active: raise ValueError("finish the open vote first")
        bill_kind = bill.first().as_atom()
        if bill_kind == b"UPGRADE" and self.upgrade_reserved:
            raise ValueError("only one unexecuted upgrade proposal is permitted")
        witnesses = ballot_witnesses(tree, sponsor_coin_ids, self.closed)
        weight = sum(row[1][1] for row in witnesses)
        if weight < MINIMUM_SPONSORSHIP: raise ValueError("sponsorship requires 10,000 eligible SGT")
        quorum(tree.root.eligible)
        duration = self.proposal_duration(voting_seconds)
        proposal = self.proposal_commitment(bill, tree.root, duration)
        clock = Coin(coin.name(), self.clock_puzzle(proposal).get_tree_hash(), uint64(0))
        return replace(self, nonce=self.nonce + 1,
                       active=OpenProposal(proposal, bill, tree.root, sequence, weight, clock.name(),
                                           voting_seconds=duration),
                       upgrade_reserved=self.upgrade_reserved or bill_kind == b"UPGRADE"), clock

    def anchored(self, birth_timestamp: int) -> Governance:
        if not self.active or self.active.opened_at or birth_timestamp <= 0:
            raise ValueError("proposal must be awaiting confirmed opening time")
        if self.active.voting_seconds is not None and birth_timestamp + self.active.voting_seconds > MAX_UINT64:
            raise ValueError("voting deadline exceeds the consensus timestamp range")
        return replace(self, active=replace(self.active, opened_at=birth_timestamp))

    def voted(self, weight: int) -> Governance:
        if not self.active or not self.active.opened_at or weight <= 0:
            raise ValueError("no confirmed open vote")
        if self.active.yes_weight + weight > self.active.snapshot.eligible:
            raise ValueError("vote weight exceeds opening supply")
        return replace(self, active=replace(self.active, yes_weight=self.active.yes_weight + weight))

    def action_key(self, proposal: bytes32, bill: Program) -> bytes32:
        return Program.to([b"APPROVED_ACTION", self.sgt.generation, proposal, bill]).get_tree_hash()

    def finalized(self) -> Governance:
        if not self.active or not self.active.opened_at: raise ValueError("no open vote to finalize")
        passed = self.active.yes_weight >= self.active.required_votes
        key = self.action_key(self.active.proposal_id, self.active.bill)
        return replace(self, active=None, closed=self.closed.add(self.active.proposal_id),
                       approved=self.approved.add(key) if passed else self.approved,
                       upgrade_reserved=self.upgrade_reserved and
                           not (self.active.bill.first().as_atom() == b"UPGRADE" and not passed))

    def executed(self, proposal: bytes32, bill: Program) -> Governance:
        closed=self.closed
        if self.reserve_status and bill.first().as_atom()==b'FUND_REDEMPTION':
            marker=self.funded_key(bytes32(list(bill.as_iter())[2].as_atom()))
            if marker not in closed.keys:closed=closed.add(marker)
        return replace(self, closed=closed, approved=self.approved.remove(self.action_key(proposal, bill)),
                       upgrade_reserved=False if bill.first().as_atom() == b"UPGRADE" else self.upgrade_reserved)


def ballot_witnesses(snapshot: HoldingsTree, coin_ids: list[bytes32], closed: ProposalSet | None = None) -> list:
    if len(set(coin_ids)) != len(coin_ids): raise ValueError("a holding may vote only once")
    result = []
    for coin_id in coin_ids:
        holding = snapshot.holdings.get(coin_id)
        if holding is None or holding.kind not in (HoldingKind.HOLDER, HoldingKind.LOCKED_HOLDER):
            raise ValueError("vote requires an unspent eligible holding from the opening snapshot")
        prior_closed_proof = []
        if holding.kind == HoldingKind.LOCKED_HOLDER:
            if closed is None or holding.lock_id not in closed.keys:
                raise ValueError("a locked holding requires its prior proposal to be closed")
            prior_closed_proof = closed.proof(holding.lock_id)
        result.append([coin_id, holding.program(), snapshot.proof(coin_id), prior_closed_proof])
    return result
