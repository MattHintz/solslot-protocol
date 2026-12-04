# Prepare a SOLS cash exchange using your own Chia node

Use this read-only tool to see what your SOLS could receive from one protected reserve coin on Testnet11. The result is a review file for [the local Offer matcher](HOLDER_OFFER_FILES.md). You can read the quote before opening a wallet. This tool never creates an order, signs an Offer or sends a transaction.

## What to have ready

Use the Chia version pinned in this repository and a synced local Testnet11 full node configured for its normal private RPC. The tool connects only to your computer's loopback address using Chia’s existing TLS configuration. The computer’s clock must be accurate. No Solslot login, API access, wallet private key or hosted order database is involved.

Identify the following public values before quoting. A coin name is the full 32-byte ID shown by a Chia node or explorer.

| Input | What it identifies |
| --- | --- |
| Pool launcher | The reserve your SOLS belong to. Get this from a trusted generation record. A different pool can issue an entirely different token. |
| Vault launcher | The vault where you want the proceeds delivered. Use the ID recorded by your own wallet. |
| Settlement asset ID | The CAT you intend to receive. A ticker or dollar description alone cannot identify a CAT. |
| Cash coin ID | One current protected reserve coin in that asset. Choose an unspent coin. A quote is limited to what that single coin can pay. |
| Original SGT issuance coin ID | The spent governance-token issuance coin, also called the eve coin. It identifies the original issuance and lets the reader independently check the governance and payout authorities. |
| Public vault inner puzzle, when needed | If the current vault puzzle has never been revealed on-chain, get its serialized public inner puzzle from your wallet or issuance package as a text file containing hex. The tool checks that it hashes to the actual live vault coin. A puzzle hash alone cannot reconstruct its program. Never supply a seed, private key or TLS certificate here. |

## Read the quote

Run from the protocol repository with the pinned environment. Put your independently checked values in the shell variables below. One SOLS is 1,000 atomic units. This example requests a quote for 100 SOLS.

```sh
python -m scripts.read_cash_offer_inputs \
  --pool "$POOL_LAUNCHER" --vault "$VAULT_LAUNCHER" --asset "$SETTLEMENT_CAT" \
  --cash-coin "$CASH_COIN" --sgt-eve "$GOVERNANCE_ISSUANCE_COIN" \
  --vault-inner ./my-public-vault-inner.hex --tender-mojos 100000 \
  --out ./reserve-inputs.json
```

Use `--chia-root` for an alternate local Chia configuration. Omit `--vault-inner` if a previous confirmed vault spend revealed the inner puzzle that still controls the current coin. The optional `--pool-coin` and `--registry-coin` arguments pin the quote to exact observed states. If either changed, request another quote.

Check the printed source and destination, asset ID, payout, fee and deadline. Keep the file only if the terms match what you intend. Existing output files are preserved. At this stage the funds remain untouched. To proceed, make your original SOLS Offer in a compatible Chia wallet and follow [Finish a reserve cash exchange on your own computer](HOLDER_OFFER_FILES.md#finish-a-reserve-cash-exchange-on-your-own-computer).

## What the reader verifies

The reader follows the actual pool, governance registry, statutes and vault from their singleton launchers to their currently unspent coins. It reconstructs the original SGT issuance, checks which reserve programs and fee destinations belong to the same generation, and traces the protected CAT to the parent spend that created it. A current governance pause closes new cash exchanges. An outstanding deed or liability also keeps redemption closed. The local accounting code computes the gross payout, deductions and net. The vault launcher determines the receive address. The reader checks the unspent inputs again and checks for changes to the original block before returning a five-minute quote.

Supported here are the two private Testnet11 cash pool programs, version 8 and version 9, and a compatible standard holder vault. This reader accepts a known cash coin and the original generation identifiers. It does not discover every reserve or automatically select from a wallet. Each singleton lookup is bounded to 128 confirmed transitions. If a required history or public puzzle is unavailable, the reader refuses the quote. It cannot prove legal rights, real-world solvency, or the value of an asset. The quote does not reserve a coin. A later governance change, competing spend, expiry or reorganization can invalidate it. Your node checks the matched transaction against current chain state before admitting it.

The integration test uses real private Chia coins and the official Testnet11 signature domain. It verifies both supported programs and independently relays a signed, matched Offer using a separate simulator node interface. It does not connect to public Testnet11 or mainnet.
