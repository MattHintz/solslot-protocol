# Solslot on Chia Mainnet

Sols Lot, Inc. launched the Solslot protocol on Chia Mainnet on December 7, 2026. The launch created the protocol's on-chain identities and initial token balances. Customer services and property issuance have their own activation steps. [View the Mainnet Genesis spend](https://xchplorer.com/blocks/height/9680247#tx-1).

## Genesis record

| Item | Confirmed value |
| --- | --- |
| Network | Chia Mainnet |
| Founder vault creation | [Block 9,679,428](https://xchplorer.com/blocks/height/9679428) |
| Protocol Genesis | [Block 9,680,247](https://xchplorer.com/blocks/height/9680247#tx-1) |
| Genesis spend bundle ID | `2d2f18499b52914b567ea45853afb0af546212438035a9eae02cfd66733784a7` |
| Reserve pool launcher ID | `e1381a667d62b22cc3f94e64e3efcedf060cd983cca37e4b9207ef1badeb7b95` |
| SGT asset ID | `c3db01f7b4baa3695a6fc2456ec933e34d5de3258f124d778efb5f0a3a9c8286` · [SpaceScan](https://www.spacescan.io/token/c3db01f7b4baa3695a6fc2456ec933e34d5de3258f124d778efb5f0a3a9c8286) |
| SOLS asset ID | `566613671421ce11274cc0b181ad7466968aae5e29886d876d4ace89e2fb300f` · [SpaceScan](https://www.spacescan.io/token/566613671421ce11274cc0b181ad7466968aae5e29886d876d4ace89e2fb300f) |

Genesis issued **1,000,000 SGT governance units**. Three founder vaults received 10,000 each, and the remaining 970,000 entered a governed reserve with no voting power while held there. One SGT governance unit equals one raw unit. Genesis also placed **one raw SOLS unit** in the reserve, equal to **0.001 SOLS**. These are balances at Genesis.

Use the full asset ID when looking up either token. Explorer profile names and verification badges are maintained by each service. A reader using the standard three CAT decimal places can display SGT's 1,000,000 raw governance units as 1,000 CAT. Solslot counts eligible SGT votes in raw units.

## From a property to a vault

| Stage | What you see | What the protocol checks |
| --- | --- | --- |
| Property review | Browse the listing, supporting documents and purchase status without a wallet. | The listing's custody and settlement terms come into play when the collection is approved and exact SmartDeed inventory is issued. |
| Vault | Use Vault Connect to create or reopen an eligible Mainnet vault when the service supports your wallet. | An owner signs for that vault. Chia gives it a lasting launcher ID and checks the lineage of its current coin. A wallet connection, a confirmed vault and a private identity credential are separate milestones. |
| Primary purchase | When a property and payment method are available, review the asset, price, terms and receiving vault. | The purchase flow requires the eligible vault and issued inventory. Delivery is confirmed by finding the exact SmartDeed output in the buyer's vault on Chia. |
| Holding and exchange | Follow the property and any actions available for your position. | Swaps require the sanctioned pool, eligible assets and the agreed amounts. Redemption requires an approved and funded route for the relevant position. |

A **SmartDeed** records a share of financial rights under a property-specific agreement. The signed documents define the holder's rights, payment priority, costs, timing and remedies. Chia verifies the on-chain transaction and links the record to those terms. Property performance and fulfillment of the agreement depend on real-world events.

**SOLS** is the reserve asset. An eligible exchange can move a whole SmartDeed into reserve and issue SOLS in the same Chia transaction. A batch can combine individually signed offers to acquire a whole deed for that reserve and pay each buyer under their signed terms. **SGT** supplies governance voting power for protocol proposals. A vote locks eligible SGT for the relevant proposal. SmartDeed primary checkout uses an available payment method listed for that property.

## What the vault puzzle verifies

The vault has a lasting launcher ID and a current coin ID. The [vault custody puzzle](https://github.com/MattHintz/solslot-protocol/blob/58b0055704f96613b230200c3c2a9044e7ed8660/solslot_puzzles/p2_vault.clsp) requires the controlling vault puzzle to announce the agreed deed and destination. The `VSX1` swap message also binds the exact coin being moved, and the custody puzzle verifies that coin's ID. The participating vault, deed and pool spends must satisfy their respective conditions together.

The [SOLS issuance puzzle](https://github.com/MattHintz/solslot-protocol/blob/58b0055704f96613b230200c3c2a9044e7ed8660/solslot_puzzles/generation_sols_tail_v1.clsp) requires matching announcements tied to the designated pool puzzle, its exact input coin, and the token coin and amount. To see a complete exchange, follow the [Testnet11 swap at block 5,049,437](https://testnet.xchplorer.com/blocks/height/5049437#tx-3). A whole test SmartDeed entered the reserve and 900.900 test SOLS went to the vault in that spend. This is the public Testnet example.

## Customer availability at the December 7 launch

- The [1212 Sunnymeade preview](https://solslot.com/beta/1212-sunnymeade) was available for browsing. Public checkout was closed while issuance and production payment and delivery work continued. [Check current purchase availability](https://solslot.com/checkout/mainnet/availability.json).
- The three founder vaults were confirmed. Public vault enrollment and wallet compatibility were still under production verification. A confirmed empty vault establishes custody. Purchase eligibility requires separate identity and purchase checks.
- Mainnet buyer SOLS batches, SmartDeed swaps, redemptions and the Solslot bridge require their own production confirmation. The launch record and Testnet demonstration establish the milestones described above.

See the [customer guide](https://solslot.com/how-it-works) for the steps a customer sees. The [Testnet11 Genesis runbook](SOLSLOT_V2_GENESIS_RUNBOOK.md) documents a separate historical release.
