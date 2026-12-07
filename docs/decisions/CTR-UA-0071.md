### CTR-UA-0071 — A record's PQZ attachment lives at its PQZ home: the oldest generation from its holder to the reader with `0x0142`
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0071 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0071).) `pqzHomeOf(ua)` is the walk's third word; the four PQZ writes only at the home, signatures by the holder; a later generation may enable `0x0142` again, the `pqz-mlwe` group unique by the walk; `UAKindDisabled(0x0142)` only for a generation without `0x0142` behind one with it (deployed only under the owner's override); every PQZ view by one rule; one `0x0142` list per enabling generation, concatenated by the SDK by distinct key hash; the residual of two homes accepted.
**Status.** BUILT on EVM: `a40d8acc0` (`_pqzWhere`, `_host`, `PqzStateLib._auditorChecks` line-wide). UNAUDITED.
**Why.** The owner refused barring every later generation's records from PQZ (W2).
**Cost if wrong.** Two UAs of the line may each hold one `pqz-mlwe` key proven (only the secret key's holder can cause it); the reader-side rule is taken instead if a `PqzCore` property relies on one key per UA (owner P8).
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (W2, P7, P8, M5, M9); replaces rulings A5-I1 and A6-I1 of CTR-UA-0016's UA-8 Change (d) for more than two generations.

Controller calls (owner auto-run 2026-11-19, not owner rulings): `UARegistryAuxLib` had 24 B left, so the scoped readers and `pqzPopOf` / `pqzKeySigOf` moved to `UARegistryCoreLib` (`registrationOf` stays); the per-set run of this task was deferred to the round gate (every forge directory at all four sets).
