### CLI-RPC-0006 — A read that feeds a decryption never rests on a discovered endpoint alone
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-rpc.md#CLI-RPC-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0006).) Every read whose bytes enter a decryption (PQZ, Zether, chat ciphertexts) is marked; an unmarked read cannot serve one. Failover skips discovered endpoints for it (`NoTrustedEndpoint` when none is left); strict majority serves it with a discovered endpoint only when `n ≥ 3` (`AgreementNeedsThree`).
**Status.** BUILT in the crate (plan T3). UNAUDITED.
**Why.** ARCH-POS-0015 as stated (owner 2026-11-08): one unknown node can never put a ciphertext of its choice into a decryption (ARCH-POS-0013). Fable F15: chat ciphertexts are decrypted too, and a closure read without a purpose would skip the rule silently.
**Cost if wrong.** A discovered node feeds a chosen ciphertext to a holder's key.
**Source.** ARCH-POS-0015, ARCH-POS-0013; Fable review 2026-11-17 F15; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §4.5.

Change (owner 2026-11-17, the rpc spec's Q6 (b); status: SPECIFIED): under strict majority the agreeing group of a read that feeds a decryption also holds at least one named or default endpoint; a list with none is `NoTrustedEndpoint` before any request; equal answers from discovered endpoints alone decide nothing; a round whose agreeing group has none is `EndpointNoMajority` after the fallback round. It closes a majority of discovered endpoints found from one source (Fable F15).
