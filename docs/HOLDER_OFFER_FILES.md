# Keeping a SmartDeed exchange portable

A Chia Offer names the coins a wallet is willing to spend and the payments it requires in return. A signed Offer can be carried between computers. For a SmartDeed, the transaction must also satisfy that deed’s program, the receiving vault’s ownership and identity rules, and any reserve conditions. Once the necessary spends are assembled and signed, a holder can take the completed file to another Chia node. No additional signature from the website is needed for that handoff.

## Which file to keep

| Action | Wallet approval | Portable result |
| --- | --- | --- |
| Buy a reserve deed with a Chia stablecoin | Keep the original payment Offer. Approve receipt of the named deed into the verified vault after reviewing the price, fees and change. | The original Offer stays unchanged. The completed Offer includes the reserve and recipient spends. |
| Buy a reserve deed with SOLS held in a vault | Approve a single complete purchase, including the vault spend. A SOLS payment template alone lacks that authorization. | The completed Offer and signed transaction identify the same exchange. |
| Sell a deed to another verified holder for TXCH | The seller signs a listing with the price, payee and deadline. When a buyer accepts, their wallet signs the payment and verified receipt. | Keep the buyer’s original Offer, the seller’s matched part and the completed Offer. An unfilled listing can be cancelled with a separate transaction. |
| Exchange SOLS for realized reserve cash | Review the payout in the named Chia asset, sign the SOLS Offer and keep a copy. This version requires an all-cash reserve with no remaining deeds or outstanding liabilities. | A compatible client can read the reserve from Chia, match the original Offer and submit it without a company signature or hosted order database. |
| Give a whole deed to another verified holder | Both vault owners sign the same no-price transfer with their own wallet. | Once both sign, export a completed Offer or the exact signed Chia transaction. The native transfer uses a short, on-chain signing window. An ordinary receive address cannot replace the recipient vault. |
| Claim the proceeds funded for a deed in your own vault | The project has already published a funded Offer. The current verified holder checks the named deed and exact payout, then signs the vault spend. | The completed Offer can be submitted by any compatible Chia node. Settlement pays this holder and retires this deed together. Checking or saving the receipt does not submit it. |
| Collect proceeds already allocated to a reserve-owned deed | The funded program already fixes who is paid and how much. No holder approves a payment to the person pressing the button. | Keep the funded allocation’s maker Offer and the completed native Offer as well as the ordinary Chia transaction. The completed Offer settles to the fixed recipients and can be submitted through an independent node. Older saved reviews may expose only the exact Chia transaction. |

Some actions require more than a general-purpose wallet's “take offer” button. The recipient vault may have to sign first. A browser download does not establish that an exchange has settled. A completed, valid signed file is usable by anyone who possesses it, so share it only when ready to settle.

## Check the signed exchange independently

Use the Chia version pinned by this repository, with a fully matched native Offer exported from your saved review. The inspection tool runs offline. Before signing, independently review the actual deed, receiving vault, original asset ID, price, fees, change and deadline.

```sh
python scripts/inspect_matched_offer.py completed.offer
python scripts/inspect_matched_offer.py completed.offer --expect <reviewed-spend-bundle-id> --write-transaction swap.json
python scripts/inspect_matched_offer.py completed.offer --expect <reviewed-spend-bundle-id> --write-node-request node-request.json
```

The first command prints the decoded bundle ID, Offer checksum, number of spends and network fee. The second saves ordinary Chia spend-bundle JSON. The third saves the complete request body accepted by the full node’s [push_tx method](https://docs.chia.net/reference-client/rpc-reference/full-node-rpc/#push_tx). Both exports compare the ID with the review and require a new file. These commands run offline and submit nothing. Your node still has to validate the transaction against current chain state.

A verified gift has a price of zero. Select the gift mode explicitly and provide the original saved wallet review independently of the completed Offer.

```sh
python scripts/inspect_matched_offer.py gift.offer --gift-review saved-review.json \
  --expect <reviewed-spend-bundle-id> --write-node-request gift-request.json
```

The checker verifies both native vault owners’ Testnet11 signatures, the exact deed, the two vaults, the signed deadline, and the zero price and fee. Someone knowing the signed file cannot choose a different recipient. Use the normal payment mode for priced Offers. Your own node must still confirm that the inputs and time window are valid.

To submit, use your synced full node on the intended network with its normal spend-bundle submission workflow. Keep the original file and transaction ID. A lost network reply is an unknown outcome. Check for the actual spent inputs and exact created outputs before retrying. If the exact transaction has already confirmed, no further action is required. If the listing was cancelled, the inputs were spent, the deadline passed or the relevant reserve state changed, get a fresh review where possible. A different fee or destination may require a fresh signature.

## What remains outside the Offer

Discovery, matching, account navigation and notifications are conveniences. A person can take the completed native transaction elsewhere. Eligibility attestations, collection admission, valuations, custody rules and actual project funding remain prerequisites where applicable. A Chia node cannot determine whether an ACH debit will return or whether an Ethereum payment finalized by reading a Chia Offer. Those rails need their own settlement evidence before a compatible Chia delivery can complete. The new programs in this candidate do not change already issued vaults or reserve coins.

## Finish a reserve cash exchange on your own computer

In **My Solslot → Holder actions → Exchange SOLS for reserve cash**, open **Network fee and offline options** before requesting the quote. Select the option to include public reserve data. Download the reserve inputs, review the asset, exact net payout, receiving vault and deadline, then make the original signed Offer in a compatible wallet. You can keep that Offer off the Solslot website.

The reserve inputs include the public coins and lineage, the pool and governance registry state, and the terms you reviewed. A new cash exchange must carry the current on-chain permission to accept offers. The registry supplies this evidence without requiring anyone at Solslot to sign. The governance pause for new offers leaves already-funded property claims available. Obtain the reserve launcher from a trusted protocol record, use the vault ID you independently control, and read the height from your synced Testnet11 node. With the protocol installed, run the following command.

```sh
python scripts/match_cash_offer.py reserve-inputs.json original.offer \
  --pool <known-pool-launcher-id> --vault <your-vault-launcher-id> \
  --height <current-testnet11-height> --out complete.offer
```

This checks the recognized reserve program, asset and destination, actual wallet signature, fees and deadline. It creates a fresh standard Offer without sending a transaction. It also prints the expected payout coin ID, destination vault, asset, amount and transaction ID. Keep those with the file so you can check the payout directly through your node after submission. Your node makes the final decision based on current unspent coins and time. If the reserve moved since the snapshot, get current public inputs and check the terms again. Only one cash asset with no remaining deeds or liabilities is supported in this version.


### Obtain the public inputs from Chia

A [read-only command](READ_CASH_QUOTE_FROM_CHIA.md) reconstructs the reserve, current cash and governance records from your own node. It does not need the customer API, a database export or any signing keys. The pool and wallet must still belong to the correct network. A spent reserve coin, changed holdings or a governance pause can invalidate a previously prepared spend.

The matcher assumes zero native network fee unless the holder explicitly chooses another amount. A fee chosen on the website is written into the downloaded review and must agree with the fee supplied to the matcher and with the signed coin spends. For a wallet-funded fee, include `--network-fee-mojos <amount>` and, when the wallet returns native change, use `--change-puzzle-hash <expected-hash>` to independently check the change recipient. Confirm the options with `python scripts/match_cash_offer.py --help`. Refuse a change hash you do not recognize. This native TXCH fee is separate from the exchange fee paid in the settlement asset.
