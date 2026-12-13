### CTR-UA-0054 — `bls12381-multi`: every family must support the kind; disabled only with the owner's confirmation
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0054 · superseded-by: —

**Status.** EVM BUILT (the deploy probe with G2ADD; `ua_kind_0x0121` in the deploy book). Hedera: disabled, owner-confirmed
([ARCH-POS-0018](ARCH-POS-0018.md)). Soroban: PLANNED in the `ua-soroban` round, refused until then. Other families: PLANNED, each round.
**Why.** [ARCH-POS-0018](ARCH-POS-0018.md): a missing precompile never disables a kind; one rule on every chain.
**Cost if wrong.** A family that cannot hold the cap reports numbers to the owner; it never lowers the cap.
**Source.** Owner 2026-11-19: EVM supports the maximum, PQZ included, even where the chain has no native PQ support, and other chains
support it the same way; Q-SW1 option 3, since only Hedera is affected and disabling the kind there is fine while it is
not supported (no software path in this round); Q3 no `bls-bn254-multi` (the remaining questions as proposed; its Hedera consequence
superseded by ARCH-POS-0018); the plan's choice 7 (the Soroban arm moves to the `ua-soroban` round); the seven choices 5 (a chain
without EIP-2537 deploys no `0x0121` verifier and its deploy book names it; any EVM chain other than Hedera goes to the owner)
and 7 (moot).
