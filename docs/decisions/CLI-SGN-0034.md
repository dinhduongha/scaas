### CLI-SGN-0034 — Meta-tx `data` decoded and shown before signing; unknown selectors refused
- old: — · status: current · owner: no · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0034 · superseded-by: —

**Why.** With a generic self-call, opaque `data` would let a page ask for any allowlisted call; decoding against the published allowlist shows the function, its arguments and the fee class, and the two `batch` lanes are labelled apart.
**Cost if wrong.** A user signs a burn or an unwrap to a stranger while shown a transfer.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-6; §4 (opaque `data`); §13 L-12(e).
Change (2026-10-08): transfers and payments are shown by the typed `MetaTransfer` fields; a `transfer`/`pay` selector inside a `MetaTransaction` is refused; the rule covers every contract on `MetaTxBase`. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-8.
