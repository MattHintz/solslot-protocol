# Solslot Protocol

Solslot is a protocol for issuing and settling property-linked SmartDeeds on Chia. Sols Lot, Inc. launched it on **Chia Mainnet on December 7, 2026**, at [block 9,680,247](https://xchplorer.com/blocks/height/9680247#tx-1).

Read the [Mainnet deployment record](docs/MAINNET.md) for public chain evidence, canonical token IDs, the buyer journey, and the features verified at launch. The [customer site](https://solslot.com/) shows public property records and current availability.

## Protocol components

| Component | Role |
| --- | --- |
| SmartDeed | A singleton that records a share of rights under a particular property agreement. The signed agreement defines the rights and economic terms. |
| Vault and `p2_vault` | An owner-authorized singleton and its associated custody rules. The launcher ID identifies the vault across spends. A release can bind an exact SmartDeed coin to an approved destination. |
| Reserve pool | A singleton that tracks accepted SmartDeeds and reserve state. It checks eligibility and coordinates issuance or exchange with the relevant token and custody puzzles. |
| SOLS | The Chia CAT associated with the reserve. Its issuance is tied to the designated pool and the conditions of the exchange. |
| SGT and governance | SGT is the fixed-supply governance CAT. Eligible SGT votes are locked to a proposal. The governance and Statutes programs control the actions those votes authorize. |
| Registry and issuance | The property registry, proposals and launch puzzles identify and govern collections and the creation of SmartDeed singletons. |
| Payment and delivery | Available purchase paths bind payment and delivery to the particular order and vault. External payment paths also require verified provider or bridge evidence. |

This package includes puzzle generations used for development, testing and previously published releases. Use exact network, launcher IDs and puzzle hashes from the relevant deployment before interpreting a coin or building a spend. A CLVM source filename alone cannot identify a deployed puzzle. Public interfaces, indexing, identity and payment coordination are separate services.

## Work with the source

The Python package requires Python 3.10 or newer. See [pyproject.toml](pyproject.toml) for the pinned dependencies.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

- [Chialisp puzzles and Python drivers](solslot_puzzles/)
- [Test fixtures and simulations](tests/)
- [Historical Testnet11 Genesis runbook](docs/SOLSLOT_V2_GENESIS_RUNBOOK.md)
- [Solslot API coordinator](https://github.com/MattHintz/solslot-api)
- [Solslot operator portal](https://github.com/MattHintz/solslot-portal)

## License and contributions

Proprietary. All rights reserved. Copyright © 2025–2026 Matthew S. Hintz. See [LICENSE](LICENSE) for terms. This repository is published for visibility. Contact the author for licensing or collaboration.
