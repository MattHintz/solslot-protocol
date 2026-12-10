# Mainnet reserve lifecycle evidence

These tests start from protocol release `becbbe9915a645a703ca428bcf3e0419fc632669`
and execute the existing Mainnet v10 pool, v6 mint, v4 governance, deployed
Mainnet vault, restricted SOLS receiver and permanent redemption programs.
No existing Chialisp source or compiled puzzle is changed.

The generation, assets, keys, administrator, holdings, treasury and clock are
synthetic. The existing fixture uses an ACS administrator to isolate the reserve
and holder behavior. Its successful transactions establish compatibility of the
tested programs; they do not establish live balances, production authorization,
or admission by a separate API worker.

## Confirmed native paths

| Path | Verified prerequisites and result |
| --- | --- |
| SOLS for protected reserve cash | A genuine stable reserve sale creates the protected stable-CAT cash input. An original BLS-signed SOLS offer, current registered pool and registry, exact asset and custody, and admitting policy produce the requested holder payout. The test checks the 99% holder / 0.3% SGT rewards / 0.7% company split and protected cash change. |
| Cash exit while another deed remains | Two independent primary purchases and one stable reserve sale leave both deed NAV and protected cash. Mainnet prices the SOLS tender against that combined net value, pays only available cash and preserves the remaining inventory commitment. |
| SOLS for a reserve SmartDeed | A verified Mainnet BLS vault supplies its exact restricted SOLS payment with real CAT lineage. Current statutes, registry, collection valuation and an unfunded-collection governance witness authorize delivery to that vault, payment change and exact reserve/revenue/reward credits. |
| SmartDeed back to SOLS | The received deed moves through its original SmartDeed and vault programs. Two real reserve CAT outputs are first consolidated under the same custody. The exact payout uses existing reserve SOLS, preserves the one-mojo anchor and creates no fresh SOLS in this round trip. |
| Funded reserve collection | A real holder vote funds all 25 permanent collection leaves from the exact governance-bound stable-CAT treasury. A reserve-held deed then consumes its allocation and pays 99% protected backing / 0.3% rewards / 0.7% company. This remains possible under a full pause and after the old valuation expires; other funding leaves stay unspent. |

Cash and exchange tests reject signatures over the Testnet domain. Missing
registry or funding-witness legs are rejected by native validation. Collection
tests reject a missing funded leaf, confirm that funding closes the old
unfunded-sale witness, and verify that replay cannot spend an already consumed
claim. Cash tests likewise reject replay and altered requested amounts.

The cash path uses ordinary owner-controlled SOLS CAT offers. The exchange path
uses the existing restricted vault-SOLS receiver. The latter remains restricted
to the pool operations its program permits; it is not a generic peer-transfer
receiver. SGT reward payments above use the configured reward custody and do not
turn SGT governance holdings into a generic CAT balance.

## Python assembly correction

The existing `prepare_unsigned_deed_to_sols_swap` and
`build_deed_to_sols_protocol_offer` paths omitted the unfunded-collection witness
already required by the v9/v10 pool. The pool requires 40 deposit parameters,
including that witness; the constrained SOLS reserve still consumes the original
39 economic parameters.

Both helpers now accept `funding_witness`, as the reverse-direction helper
already does. They attach the witness to the pool solution, include its native
governance spend, and keep the reserve's economic ABI unchanged. Omitting a
required witness raises a clear error before signing. Historical pools retain
their original calls and reject an unexpected witness. The Mainnet round trip
proves the corrected complete native transaction.

## Atomic multi-deed batch boundary

A single-deed primary batch with multiple original buyer offers succeeds in the
reserve fixtures. Two separately confirmed single-deed batches also succeed.

An atomic primary batch spanning two deeds currently **fails submission to the
pinned Chia 2.7.4 node**. Its CLVM and aggregate signatures pass native
prevalidation. During mempool admission, the later statutes `PRIMARY_EVIDENCE`
spend qualifies for singleton fast forwarding and resolves to the same effective
statutes coin as the first spend. The node rejects that duplicate effective tip
with `INVALID_SPEND_BUNDLE`.

The regression test reproduces the valid prevalidation, identifies the repeated
statutes tip using the node's actual lineage evidence, checks the rejection, and
confirms that the original pool and buyer inputs remain unspent. It does not
disable fast-forward handling, bypass the mempool, alter deployed puzzles, or
reinterpret that rejection as a successful batch. Do not admit atomic
multi-deed batches on the strength of the single-deed tests.

## Validation

```sh
python -m pytest -q tests/test_mainnet_reserve_lifecycle_native.py \
  tests/test_mainnet_reserve_actions_native.py
python -m pytest -q tests/test_generation_sols_reserve_native.py \
  tests/test_sols_swap_v4_driver.py tests/test_generation_pool_native.py
```

The Mainnet lifecycle file has five cases: two cash-state variants, funded
collection, the bidirectional exchange, and the atomic-batch admission boundary.
The separate original Mainnet reserve-sale test remains unchanged.
