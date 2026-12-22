### CTR-GOV-0008 — MODERATE: later, with flags 5-8
- old: governance:D8 · status: current · owner: yes · date: 2026-11-02 · normative: decisions/CTR-GOV-0008.md#CTR-GOV-0008 · superseded-by: —

**Rule.** Bit 21 `MODERATE` (bit 9 until CTR-GOV-0018): a holder moves units out of an account with no record. One direct entry `moderatedTransfer(bytes32 from, bytes32 to, uint256 amount, bytes32 ref)` on `_uaMove`, no `mtx` or `ua` twin; it refuses 0, `pad(UA_POOL)`, `pad(SHIELD_POOL)`, `pad(this)`, an unregistered or non-SIGNING derived `to`, and a native `from` with code; it passes `FREEZE` and `ALLOWLIST`; its scope is any or a registry. Bit 9 joins the CTR-AS-0002 disclosure and `termsHash`; CTR-TOK-0010, the contracts README §3 and architecture.md are amended.
**Status.** Decided as recommended, later: built with the regulated implementations. Only the bit number is taken (21, `GovernanceBits.MODERATE`), 0 B; SPECIFIED.
**Why.** A moderator without the refusals reaches tender deposits, vesting clones, wrapper reserves and pools; refusing a `from` with code leaves Safe-held balances out of reach, the lesser hole.
**Cost if wrong.** Three normative sentences rewritten; bytes on the plain kinds later.
**Change (owner 2026-11-03).** `forceTransfer` moves on an unhooked body with its own refusals of both pools and `this`: a hook would stop it on the frozen account it exists for. `moderatedTransfer` stays on the hooked path: "passes `FREEZE` and `ALLOWLIST`" above means it is subject to them, so a frozen `from` is refused, a paused token refuses it and the receiver check applies (`permission-model.md` F11). A review read the word as a bypass and the controller relayed that; corrected the same day.
**Change (owner 2026-11-05).** The entry moves to bit 22. Old: bit 21 `MODERATE` carries `moderatedTransfer`, a contract-only holder moving units with no record. New: the transfer power, its entry and its refusals move unchanged to bit 22 `OPERATOR_TRANSFER` as `operatorTransfer` ([CTR-GOV-0020](CTR-GOV-0020.md)), any holder; bit 21 keeps its name and its contract-only rule (CTR-AS-0003, RK-1) and is re-scoped by the owner to other hierarchical moderation, meaning TBD, no body built. Why: the loyalty / point-of-sale case needs the transfer power for any holder within a daily cap, which is not what a moderation bit means. Cost if wrong: bit 21's meaning stays open until the owner states it. Status: SPECIFIED (`superpowers/specs/2026-11-05-regulated-kinds.md` §3.4).
**Source.** `research/governance/permission-model.md` §3, §6; `research/governance/permission-model-attack.md` A4.
Change (2026-11-10, ua-mtx-merge T19; owner 2026-11-05; status: the bit BUILT, its body SPECIFIED): bit 21 `MODERATE` is in the masks of the kinds 8–13 and contract-only (an `msig` UA counts, [CTR-AS-0020](../contracts/asset-suite.md#CTR-AS-0020); T24 `295e073b`, T25 `23eb0f37`); the owner re-scoped it to other hierarchical moderation, meaning to be stated, so no body is built. The transfer power this entry drafted is bit 22 `OPERATOR_TRANSFER`, any holder ([CTR-GOV-0020](CTR-GOV-0020.md), BUILT T32 `e46cdb71`).

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **bit 21 `MODERATE` carries the per-seller tax-account
mapping of a taxed confidential payment.** Its holder sets, at once, the tax account of a seller UA on the token
(0 returns the seller to the token's default, which a holder of bit 23 sets); no delay, since an entry can only point
tax at another valid account and is set back at once. The bit keeps its contract-only rule (an `msig` UA counts) and
its place in the masks of kinds 8–13; no other moderation power is stated by this Change. The bit stays a scalar bit:
the mapping setter moves no amount and passes the scalar 0, so of a limited grant's words `validUntil`, `maxUses`
(one use per change) and `scope` (applied to the seller) bind it, `total` and `perWindow` are not spent, and a grant
with `min > 0` cannot map. Rule:
[CTR-AS-0032](CTR-AS-0032.md); spec [PTX-0008](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0008).
