# Review a SOLS buyer group offline

A buyer can share the original Chia `.offer` file directly with a prospective matcher. Treat original wallet offers as private. Anyone holding a valid offer may be able to take it under its signed terms. The following tool works entirely on the local machine. It does not require a Solslot account, price feed, wallet, database, RPC connection or running order book. It never signs or submits a transaction.

Use the installed protocol package or run from its source tree with its Chia dependencies installed. Supply an expected generation, a SOLS CAT ID, one payment asset and a whole-deed reference cost in the smallest units of that payment asset. Check these identifiers independently before using real offers. An offer can commit to a particular asset without proving the deployment generation you selected.

## Example with original simulator files

These files were retained from a local two-buyer Testnet11-signature SpendSim purchase that returned each buyer’s change. The identifiers, amounts and target below are synthetic and do not represent the public market.

```bash
python -m solslot_puzzles.inspect_sols_offers \
  --generation 0x0101010101010101010101010101010101010101010101010101010101010101 \
  --sols-asset 0xa46dc89470200522289af0fd00305367219e690a2c576c5906a2e0a4d306b0bb \
  --payment-asset txch --target-atomic 303000 \
  tests/fixtures/offline_sols_buyers/txch-0.offer \
  tests/fixtures/offline_sols_buyers/txch-1.offer
```

The two files offer 111,000 and 222,000 TXCH mojos and request 300.300 and 600.600 test SOLS. Together they cover a 303,000-mojo reference target. Change only the target to `333001` and the group is one mojo short. In both cases the tool returns `settlementReady=false`.

To repeat the example with a Chia CAT, select `cat-0.offer` and `cat-1.offer` from the same fixture directory. For `--payment-asset`, use their exact synthetic CAT ID `0x7eb1a648686f30b33453eb709d2feaf77661727348c84914adf388e8d349836d`. A single group may contain up to 32 original offers for the same asset.

The report identifies each original file by its SHA-256, gives its Testnet11 BLS condition count, and shows the signed amounts and recipient puzzle hash. The group commitment depends on the order of the files. Keep this order if comparing the review with a proposed native settlement. A condition count of zero means the puzzle did not require a BLS signature. No signature is inferred in that case.

Before settlement, the live chain must still prove unspent inputs, eligible inventory, an approved payment route, a fresh signed price, the deed entering reserve, the promised SOLS and any change, and applicable fees. A computed cash surplus does not certify the amount of any individual buyer’s change. This command emits review data only. It cannot produce a spend bundle or move funds.
