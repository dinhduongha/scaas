### CLI-SGN-0041 — A portable UA record is signed as typed data; a registry call is built from named fields
- old: — · status: current · owner: yes · date: 2026-10-31 · normative: clients/signers-clientkeys.md#CLI-SGN-0041 · superseded-by: —

**Rule.** `portableTypedData(primaryType, message)` returns the exact `eth_signTypedData_v4` JSON of a portable record (domain `name` + `version` only, CTR-UA-0007); a native `msig` member signs that, never `personal_sign`. `registrationArgs` returns `{entry, args, kemFill}`, the CTR-UA-0036 call as named fields: the typed entry where the kind has one, the KEM key in full, or the hash commit plus its fill only when the call is over `REGISTER_CALLDATA_LIMIT` (CTR-UA-0032). Every UA library has the same builder (ua-libraries.md). Owner 2026-10-31 for the typed records and the explicit parameters; builder names and shapes are controller calls, owner may override.
**Why.** One reference builder, checked row by row against `portable.json`, so a wallet never hand-assembles typed data or ABI arguments.
**Cost if wrong.** A builder change regenerates the vector rows.
**Source.** plan `superpowers/plans/2026-10-31-typed-signing.md`. Status: built in typed-signing P1, R1, R1b (clientkeys, ua-rs), P6, P7, R2 (wrappers, reproducers; the wrappers take JSON in and out, one shim in ua-rs).
