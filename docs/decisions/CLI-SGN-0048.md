### CLI-SGN-0048 — A service pull signs one `UAMetaTransfer` bound to the service; `entryRef` is the operation's digest, rebuilt and shown
- old: — · status: current · owner: yes · date: 2026-11-10 · normative: clients/signers-clientkeys.md#CLI-SGN-0048 · superseded-by: —

**Why.** `approve` is gone (CTR-TOK-0001); a service contract takes a payer's tokens by the payer's one signed transfer whose
`relayer` is the service (the service-pull spec, owner-approved 2026-11-09, option A of §4: one signature). The signer is the
only place the operation is checked before the payer commits to it, so it rebuilds the digest from the typed data it shows.
**Cost if wrong.** A signer that hashes another preimage than it shows commits the payer to an operation never seen (who is
paid out, when); a relay fee at the pull's own nonce reverts the whole relay.
**Status.** BUILT: clientkeys `buildServicePull` (`ua-mtx-merge` T78); `ua-rs`, the C ABI, `ua-cxx`, `ua-dart-frb` (ua-rs-sign
T20e2). The id is the next free one after CLI-SGN-0047 (`docs_check.py resolve`, the spec's C6). UNAUDITED.
**Source.** [service-pull spec](../superpowers/specs/2026-11-09-service-pull.md) §3, §10, §11; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T20e2.
