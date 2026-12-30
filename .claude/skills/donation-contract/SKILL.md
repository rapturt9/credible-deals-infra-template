---
name: donation-contract
description: Set up or check a donation deal with a smart contract, so the money is locked before the model answers. Use for every deal with money or donations.
---

# Donation deal with a smart contract

`contracts/DonationDeals.sol` holds the money. Nobody owns it, and nobody can take money out early or send it to a place that was not announced. If the judge stays silent until the deadline, the default charity gets the money. It works on Ethereum mainnet (chain 1). Ethereum mainnet (chain 1) is the default and named first for donations, payments, attestations and contracts; other proven ways stay possible where clearly better (a charity that has only another proven address, or a card/bank donation with a receipt), with a one-line reason. Sepolia (chain 11155111) is the test network.

What it does not solve: the judge still decides whether the deal was kept. Choose a judge who is not the giver if you can, and name them in the offer. Whoever reads the offer should also read `if_refused_goes_to`: when it is the giver, say so in the offer; a second charity is more believable.

1. Test first, free: `forge test`, then a local chain (`anvil`), then Sepolia (chain 11155111), where the coins have no value. Sepolia needs free test ETH from a faucet (no account needed for some faucets, otherwise Ram's wallet does it); never use real money for tests.
2. Check every charity address at the charity's own official site and record URL + date + EIP-55 checksum. The built-in default list is empty because no official Ethereum address could be verified on the charities' own pages (checked 2026-12-29). `credible-deals charities --check-onchain` checks checksums and bytecode on Ethereum mainnet (chain 1). A wrong address loses the money for ever.
3. Deploy on Ethereum mainnet (or Sepolia for tests) with USDC and the list of charities:
   Ethereum USDC: `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (Circle official page, read 2026-12-29). Sepolia USDC test token: `0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238`.
   `forge create contracts/DonationDeals.sol:DonationDeals --rpc-url URL --account NAME --broadcast --constructor-args TOKEN "[CHARITY,CHARITY]"`
4. Take the SHA-256 of the signed offer, approve the token and open the deal:
   `cast send TOKEN "approve(address,uint256)" CONTRACT AMOUNT --account NAME --rpc-url URL`
   `cast send CONTRACT "open(bytes32,uint256,address,uint64,uint16,address)" 0xOFFER_SHA AMOUNT JUDGE DEADLINE DEFAULT_CHARITY IF_REFUSED --account NAME --rpc-url URL`
5. Anybody checks it: `credible-deals check-donation-deal --contract CONTRACT --id N --offer-sha256 OFFER_SHA` (chain defaults to Ethereum mainnet, chain 1; use `--chain sepolia` only for tests). Put this result into the offer only when it says `money_locked_now: true`.
6. After the answer the judge calls `pay(id, charity, answerHash)` or `refuse(id, reasonHash)` and publishes the text behind the hash.

Attestations: the default is a free signed off-chain Ethereum Attestation Service (EAS) record (mainnet EAS `0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587`, SchemaRegistry `0xA7b39296258348C78294F95B872b282326A97BDF`; Sepolia EAS `0xC2679fBD37d54388Ce493F1DB75320D236e1815e`, SchemaRegistry `0x0a7E2Ff54e76B8E6659aedc9103FB21c038050D0`; official deployments: https://github.com/ethereum-attestation-service/eas-contracts/tree/master/deployments). Writing an attestation on-chain is optional and costs gas.

Fees beside small amounts (measured on a local Ethereum mainnet fork, 2026-12-29; estimates, not a bill): deploy 836,450 gas (~$0.072); per deal approve + lock + pay 347,991 gas (~$0.030) at 0.05447 gwei and ETH $1,581.49; at 1 gwei ~$0.55 per deal; at 10 gwei ~$5.50 per deal and ~$13.23 deploy. Show the fee beside any 10-cent or $1 amount: at 10 gwei the ~$5.50 fee is 55x a 10-cent donation and 5.5x a $1 donation. Cheaper ways that stay on Ethereum: (a) one collected donation with a public list of the single amounts (one settlement tx); (b) one timestamp for many records: free signed off-chain EAS attestation (EIP-712, no transaction, no gas) or one on-chain anchor for a Merkle root of many records; (c) one shared DonationDeals deployment for many deals (deploy fee amortized). The contract as written opens and settles each deal separately (approve + open + pay); do not promise one transaction per deal unless one collected transaction is implemented and tested. Ethereum mainnet explorer: https://etherscan.io ; Sepolia: https://sepolia.etherscan.io .

Real money: ask the owner before each deployment and each deposit, with the exact amount and network (Ethereum mainnet, chain 1). Use a wallet that holds only what these deals need. The key stays in the wallet program (`cast wallet import`), never in a file of this repository, in a command line or in a chat. The contract has tests but no outside audit; keep the amounts small.
