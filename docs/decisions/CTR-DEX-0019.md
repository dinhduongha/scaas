### CTR-DEX-0019 — dex must be a contract, nothing more (owner-accepted residual risk)
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0019 · superseded-by: —

**Why.** The owner decided against a token-side DEX registry or codehash allowlist: the token requires only that `dex` is a contract and consults no registry (the factory's `isDex`, CTR-DEX-0024, is advisory, for clients and the node). A phishing contract named as `dex` can take the signed amount; the mitigations are off chain — clients warn and by default refuse to build or sign for a `dex` off the chain profile's DEX list (for `mtxWrap`: a registered wrapper), wallets show `dex`, and the node routes only to listed DEXes.
**Cost if wrong.** A user who overrides the client refusal and signs for a malicious contract loses the signed amount.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §4, §8 Q5, §13 (N-H1).
Change (2026-10-08): wording only — the token consults no registry; the factory's advisory `isDex` (CTR-DEX-0024) is for clients and the node.
Change (2026-11-11, Fable review B P2-1; controller call under the owner's leave; status: BUILT on branch `ua-mtx-fix-contracts`, UNAUDITED): the bound "takes the signed amount" was not true: `restorePulled` gave capacity back without the tokens, so a hostile `dex` could loop pull, restore, pull and take the signer's whole balance within `validUntil`. The restore now moves the tokens back ([CTR-DEX-0027](CTR-DEX-0027.md)); the rule's bound holds again.
