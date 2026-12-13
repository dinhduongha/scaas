### CTR-UA-0055 — `bls12381-multi`: member keys are `0x0106`-format, derived on the `0x0121` path
- old: — · status: current · owner: no · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0055 · superseded-by: —

**Status.** BUILT in ua-rs (`ua_key(0x0121, account, 0)`, EIP-2333) and the clients.
**Why.** As MuSig2 / FROST participants: layer 1 keeps a member key on its own path; the DSTs keep it apart from a `0x0106` use.
**Cost if wrong.** A wallet that reuses one key for `0x0106` and a group gains nothing an attacker could use (distinct DSTs).
**Source.** Follows CTR-UA-0010 (MuSig2 / FROST precedent); Q8 ("the rest as proposed": a member key may also be a `0x0106` UA's).
