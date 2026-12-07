<a id="ARCH-POS-0004"></a>
### ARCH-POS-0004 — Market-neutral protocol and docs
- old: owner:2026-10-06:market-neutral · status: current · owner: yes · date: 2026-10-06 · normative: decisions/ARCH-POS-0004.md#ARCH-POS-0004 · superseded-by: —

**Rule.** SCaaS names no country's law, currency or regulator in its protocol, contracts or docs. Data protection is
specified as technical controls (no personal data on chain, off-chain linkage, minimized node state, crypto-shredding,
disclosure) that a deployment maps to its own regime (GDPR-class: lawful basis, minimization, erasure, retention,
cross-border transfer, processor agreements).
**Why.** SCaaS is sold worldwide. A rule written for one market either does not apply elsewhere or reads as a
compliance claim the product cannot make for every deployment.
**Cost if wrong.** A deployment in a market with stricter rules must add controls on its side; the generic controls
are designed to be the strict superset.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) lines 94, 1959.

<a id="ARCH-POS-0005"></a>
Change (2026-11-10, ua-mtx-merge T19; pay-meta-tax spec §10; status: BUILT on branch `ua-mtx-merge`, UNAUDITED): "no personal data on chain" becomes a recommendation for payment metadata (owner O5): a business identifier in clear is not recommended and never refused, wallets warn ([ARCH-POS-0017](ARCH-POS-0017.md)); the technical controls stay.
