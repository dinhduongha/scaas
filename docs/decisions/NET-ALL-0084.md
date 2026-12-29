### NET-ALL-0084 — One UA checklist for every family's spec
- old: — · status: current · owner: yes · date: 2026-10-30 · normative: networks/README.md#NET-ALL-0084 · superseded-by: —

**Rule.** Every family's UA spec answers the 19-row checklist of networks/README.md NET-ALL-0084 in its own §0 (or says
why a row does not apply): a shared answer that is the same on every chain, and a family-specific part that states the
chain's own mechanics. The rows come from the UA-Soroban spec's §0 (S1–S18, S13 split into classical Zether S13a and
PQZ S13b). Owner request 2026-10-30. Status: current (docs).
**Why.** The same questions must be asked of NEAR, Cosmos / Sui / Aptos / Solana, Algorand and TON as of Soroban, so
no family spec silently skips one, while the answers keep each chain's real mechanics.
**Cost if wrong.** A family whose mechanics do not fit a row explains why in its spec.
**Source.** The UA-Soroban spec, `docs/superpowers/specs/2026-10-30-ua-soroban-design.md` §0.

Change (2026-10-31, owner, typed-signing; plan `superpowers/plans/2026-10-31-typed-signing.md`): row 2 of the checklist now also asks for the typed portable records hashed byte-identically (CTR-UA-0007; the typed EIP-712 form is the EVM family's readable form, other families keep their own, NET-ALL-0023), explicit named registry arguments (CTR-UA-0036) and a `kind_name` view (CTR-UA-0035). It binds every family's UA round. The row count stays 19. Status: docs, typed-signing PD; Soroban `ua8-soroban`.
Change (2026-11-02, typed-signing CD; owner explicit-parameter rule 2026-10-31; status: documented; the `main` merge commit is added when it lands): new checklist row 20, explicit parameters on every family, answered in each family's UA round (NEAR and Algorand separately); EVM answers it in CTR-MTX-0029 and CTR-UA-0036; Soroban's answer is the `ua8-soroban` branch's.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R15; status: SPECIFIED, a checklist question only): new row "Per operation, how many contract-verified signed entries, and which subjects take them?", answered per [NET-ALL-0028](../networks/README.md#NET-ALL-0028); UA-Soroban: one, `ua_*`, derived ids only, natives by `require_auth` on the direct entry ([NET-SOR-0020](../networks/soroban.md#NET-SOR-0020)).

Change (2026-11-19, owner; status: BUILT on branch `prefreeze-contracts`): the UA-8 portable-registry round of a family is `ua-portable-<family>` (was `ua8-<family>`), the term of its plan (UA-8 portable UA registrations); the names are `ua-<family>`, `ua-portable-<family>`, `zether-<family>` (AGENTS.md, [NET-ALL-0084](../networks/README.md#NET-ALL-0084)). The node's Soroban test is `scaas-node/tests/e2e_ua_portable_soroban.rs` (tests `ua_portable_*`), its runner `smartcontracts/soroban/scripts/e2e-ua-portable-local.sh`. History keeps `ua8-<family>`: run files, the plan and spec files already written, earlier decisions, legacy/, the remote `ua8-*` branches; the Soroban registry's test module `test_ua8.rs` keeps its name until the families' contract redeploy. Source: owner 2026-11-19: the name is settled on ua-portable, done now.
