### NET-SOR-0019 — Soroban receivability: only a UA that can spend here
- old: — · status: current · owner: no · date: 2026-10-30 · normative: networks/soroban.md#NET-SOR-0019 · superseded-by: —

**Rule.** `receivable(ua)` is true only for a registered, enabled-kind UA with a chain-checked `pop` and, for `msig`, Soroban-signable weight at least the threshold (`Registration.signable`, fixed at `register`); false for an unregistered id; a part the chain cannot verify is `NotVerifiable` whatever `relayer` says.
**Why.** CTR-UA-0023: a registrable but unusable account can receive and never spend; UA-8 P11.5. The token tells `UaNotRegistered` from `UaNotReceivable` on the failure path only, so the hot path reads one flag.
**Cost if wrong.** A few `msig` forms register for discovery only; Part B's relayer-checked mode adds the `Relayer` parts without a caller change (C13).

**Spec rows recorded here** (UA-Soroban spec §0):
- **S9 — Which UAs may receive** (who: controller call; status: built, branch `ua-soroban` T3, T5). Options: any registered UA / only a UA that can spend on Soroban. Choice and why: **only a UA that can spend here**: registered, kind enabled, `pop` checked by the chain, and for `msig` the weight of members Soroban can verify for signing ≥ threshold (`Registration.signable`, computed at `register`). Else `UaNotReceivable`. CTR-UA-0023: a registrable but unusable account can receive and never spend; UA-8 P11.5. Cost if wrong: a few `msig` forms register for discovery only.

**Plan decisions recorded here:**
- **SOR-D6 — UA-Soroban and unverifiable parts** (controller proposal, owner may override; status: built, T3). In UA-Soroban a signature part the chain cannot verify (an `evm-contract` member's slot, any `MemberSig` of a kind outside MEMBER) is `NotVerifiable`, whatever `relayer` says; `relayer` is accepted and ignored for chain-verified parts (UA8-D18). Part B's B4 adds the relayer-checked mode on top, with no caller change (C13).

**Source.** the UA-Soroban spec `superpowers/specs/2026-10-30-ua-soroban-design.md` and plan `superpowers/plans/2026-10-30-ua-soroban.md`; branch `ua-soroban`
