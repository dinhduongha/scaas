### NET-ALG-0006 — Algorand signatures: "MX" sign-bytes for natives, tagged auth for records
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0006 · superseded-by: —

**Rule.** `ed25519verify_bare` over the wallet's sign-bytes form `"MX" ‖ text` (not `ed25519verify`, controller call
refining spec §0), `ecdsa_verify Secp256k1 / Secp256r1` (controller call, accepted by the owner). A native address
signs with its current authority; an address rekeyed to a LogicSig or msig signs through an account record. Task 12
choices (controller 2026-10-28): auth tagged 1 ed25519 / 2 secp256k1 / 3 passkey / 4 msig, a native signature untagged
64 B; passkey per NET-ALL-0004, fields ≤ 1 KiB; secp256k1 high-s refused by the opcode. Wallet support checked
2026-10-29: ARC-60 is a Draft with another signing form; algosdk `signBytes` / Pera Connect `signData` sign `"MX"` ‖
bytes, which SCaaS checks; the form may move to ARC-60's (spec §11). Status: BUILT (`70d34e8b`, `944ba770`).
**Why.** A wallet cannot sign `"ProgData"`-prefixed bytes; `"MX"` is what Algorand wallets sign for arbitrary data.
**Cost if wrong.** A wallet API change means a new signed form and vectors.
**Source.** spec §0, §4.3, §4.6, §11; near-algorand Task 12 report; ARC-60.
