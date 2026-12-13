### NODE-DEX-0016 — The venue serves only DEXes on the chain profile's DEX list
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: node/dex-venue.md#NODE-DEX-0016 · superseded-by: —

**Why.** The token requires only that `dex` is a contract; a contract made to look like a DEX can report any fill and take the signed amount. The owner accepted that residual risk (2026-10-08) and placed the defence off chain: the node never routes, settles, replicates or lists an order for an unlisted DEX.
**Cost if wrong.** The node lends its relay and its book to a phishing contract.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §4 (phishing `dex`), §3 MG-6; §8 Q5; §13 N-H1.

Under "Networks — common model":
