### CTR-AS-0020 — A threshold UA counts as a contract for bits 5-7, 10, 21; bit 22 takes any holder
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: contracts/asset-suite.md#CTR-AS-0020 · superseded-by: —

**Status.** BUILT on branch `ua-mtx-merge`, T24 `295e073b` (`GovernanceLib._check`, `GovernanceBits.REGULATED_ROLES`), T32 `e46cdb71` (bit 22's entry); UNAUDITED. Tests `test/governance/GovRelax.t.sol`, `test/as/RegulatedInit.t.sol`.
**Why.** A regulated role needs a holder that can be a multisig; on a family without contract wallets the threshold UA is that multisig. The loyalty case of bit 22 needs a clerk's single key.
**Cost if wrong.** A single-key derived UA as issuer is one stolen key from freezing and seizing every holder.
**Source.** `superpowers/specs/2026-11-05-regulated-kinds.md` §13 RK-1, §2.1 (F-01, owner 2026-11-05); CTR-AS-0003's Change; CTR-GOV-0020.
