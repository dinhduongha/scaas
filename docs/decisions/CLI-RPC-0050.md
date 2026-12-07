<a id="CLI-RPC-0050"></a>
### CLI-RPC-0050 — Owner rulings on the `scaas-rpc` questions, 2026-11-17
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: decisions/CLI-RPC-0050.md#CLI-RPC-0050 · superseded-by: —

**Rule.** Owner 2026-11-17, Q1–Q5 as proposed: the review's answers to the spec's §15 Q1–Q5 and the depth scan, each as stated.
1. **Q1:** the crate lives at `clients/scaas-rpc`.
2. **Q2:** the app contract's endpoint lists follow this crate: `strict_majority` with one endpoint is refused; failover moves on at any HTTP error status, not only 5xx; a failover endpoint's revert is no verdict, its data kept in `EndpointAllFailed`; `BroadcastRejected` and every send outcome are never final, and the app's text says so; the app appends `EndpointListEmpty`, `NoTrustedEndpoint` and `AgreementNeedsThree`; `n = 2` is allowed (it detects one liar, tolerates no failure), three are needed only for a discovered endpoint feeding a decryption.
3. **Q3:** after this round, the reference readers `pqz-read` and `zether-read-balance` take CLI-RPC-0005's block choice (the (⌊n/2⌋ + 1)-th highest) with its fallback round, inside `ua-rs` and `zether-prover`, keeping `curl`; no new dependency below the SDK.
4. **Q4:** non-EVM failover is in this round, after the EVM part (plan T1–T13) is reviewed, family by family, with the first-endpoint status carve-out of CLI-RPC-0004 written and tested first; a family without an e2e baseline gets no step (b).
5. **Q5:** the verifier takes the crate's (the node's) revert classifier, the revert data kept as bytes; a revert stays a refusal by name in the verifier.
6. **The depth scan:** `ua-rs` exposes its flat JSON depth scan as `pub fn depth_within`; `bounded` stays crate-private.
**Status.** 1 and 6 BUILT (plan T1); 2 is the app contract's, written by its own writer; 3 after this round; 4 BUILT for Hedera, Soroban, Solana, NEAR, Algorand, Aptos, Sui, Cosmos and TON (plan T14–T22); 5 BUILT (plan T9). UNAUDITED.
**Why.** One rule on every consumer; the review's reasons are in the spec's §15.
**Cost if wrong.** Two endpoint rules between the app's default build and its `scaas` build; reference readers whose block one endpoint can move back.
**Source.** Owner 2026-11-17: Q1–Q5 as proposed; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §15; Fable review 2026-11-17 (kept outside the repository).

Change (owner 2026-11-17): **Q6 (b)** settled as recommended; the rule is CLI-RPC-0006's Change. No question of the rpc spec is left open.
