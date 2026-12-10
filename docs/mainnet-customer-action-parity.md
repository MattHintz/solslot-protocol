# Mainnet customer action dependencies

This additive port reuses the token and gift implementations reviewed on the
`testnet/vault-peer-actions-20261203` release (`0784e07ca6ad58af54bc58ef146a476d8c8cee1b`).
Its parent is the existing Mainnet native administration release
`58b0055704f96613b230200c3c2a9044e7ed8660`.

The existing Mainnet generation, vault, pool, governance and mint puzzle sources
and compiled bytes are unchanged. A new optional token receiver is bound to the
existing Mainnet vault module. Creating this receiver does not change any current
vault or redirect an existing deposit.

| Module | Tree hash |
| --- | --- |
| Existing Mainnet vault | `ae8e05a93d270ac44429a1d7e44cfc3c4e5c5a036c9ea33d1766ae81fbfe1a55` |
| Additive Mainnet token receiver | `d981c8722ca90c4607aa522b4f57fc40c4366dc5077a099c1636c1c533ea0995` |
| Original Testnet token receiver | `96ae04b0c208b257c55aef09c99215e6056e81b0e1bfaef3faa50b3b4db55c40` |

Mainnet token and verified gift constructors require the existing Mainnet vault
program and the Mainnet signing domain. Testnet program/signature substitution
fails. The native token test includes a confirmed deposit, exact spend, recipient,
change and network fee. Gift tests execute the same confirmed two-holder
transaction with separate owner signatures. The synthetic holder fixture supports
BLS and EVM owners for downstream API and browser verification.

The Mainnet reserve fixtures execute the existing v10 pool, v6 Mainnet mint and
v4 governance kernel, with genuine simulated proposal clocks, native Mainnet price
signatures and validator-stamped identity. All keys, launchers, values, treasury
funds and nodes in these tests are synthetic. The administrator fixture uses ACS
to isolate holder behavior and is not a representation of production genesis.

The offline verified-gift inspector accepts an explicit trusted network selection;
its default remains Testnet11. Mainnet recovery requires `--network mainnet` and
checks the existing Mainnet vault module and both owner signature domains. A
network field inside the offer or saved review cannot select that trust boundary.
Paid holder resale is not enabled for the deployed Mainnet vault program. Neither
this package nor its fixtures select a live route, enable a customer feature,
sign for a customer or issue an identity stamp in production.

Targeted validation:

```sh
python -m pytest -q tests/test_vault_token_compilation.py \
  tests/test_vault_token_transfers_native.py \
  tests/test_mainnet_customer_token_native.py \
  tests/test_mainnet_customer_gifts_native.py \
  tests/test_mainnet_reserve_actions_native.py \
  tests/test_generation_verified_deed_transfer_native.py
```

This suite passed all 12 tests at the initial port. Production action admission
still requires an owner-authenticated, fresh Mainnet generation read and a pinned
feature profile in the separate API worker.
