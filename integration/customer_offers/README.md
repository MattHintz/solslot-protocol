# Reproduce native Offers across the protocol and customer API

These integration tests start private Chia simulators. They exercise a complete exchange using local Testnet identities and ordinary Chia encodings. They do not connect to customer accounts or send anything to a public network. Install the reviewed protocol and API development dependencies in the same Python environment. From the protocol checkout, run the following with the matching API source on disk.

```sh
API=/absolute/path/to/matching/solslot-api
PYTHONPATH="$PWD:$API:$PWD/integration/customer_offers" python -m pytest -q integration/customer_offers
```

The tests cover original and matched Chia Offers, funded property payouts, reserve purchase using a synthetic Chia stablecoin, change, lost replies, recovery, independent submission, stale chain state and read counts. The irreversible actions occur only inside the simulator. Each fixture starts a new local chain. The browser, external wallet apps, public nodes and payment providers require separate field tests.

### A verified holder collecting after a project pays

Run `python -m pytest -q integration/customer_offers/test_individual_funded_claim_http.py` with the same environment. Both the protocol checkout and matching API checkout must include their test modules. No prior receipt, review, database, operator script or internet connection is needed. This test uses the Testnet11 signature domain from the installed Chia network configuration before it issues the local coins. It follows a single original deed through reserve entry, a purchase with SOLS, project funding, the new owner's signed claim, delivery to that owner's vault, and retirement. Two scenarios cover independent submission of a native signed .offer file and resubmission from a persisted site receipt after a node outage. It also checks simultaneous reviews and subsequent attempts to collect twice. Issuer and identity setup are synthetic. No real dollar payment is represented by the example amount.

If needed for independent wallet-interface tests, set `SOLSLOT_HOLDER_HTTP_FIXTURES` to a new private local directory. This optional export writes only synthetic simulator records and does not change the test.

### Collecting an allocation for a deed that is still in the reserve

Run `python -m pytest -q integration/customer_offers/test_holder_collect_http.py` with the matching protocol and API. The funded coin fixes the three payout destinations. The original funding Offer represents that allocation, even though no person needs to sign this permissionless claim. The receipts test both the hosted submitter and independent submission of the completed native Offer. The independent node verifies the retirement of the original deed, the reserve cash and the two fee outputs. Old receipts without an Offer still export their original Chia transaction.

### Vault payments and holder-to-holder exchanges

The API's reviewed protocol commit supplies this integration suite. It covers a holder choosing transferable SOLS when depositing a deed, an ordinary onward payment, and a paid SmartDeed sale followed by a verified gift between those same vaults. The matching API also runs its wallet and gift tests against the same protocol. These are private simulator tests.
