### CTR-UA-0068 — No answer from a verify-only verifier falls back to the holder's verdict; an answer 0 refuses
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0068 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0068).) The verifier maps its precompile to {1, 0, `PqNoAnswer`} (lengths first, an explicit gas limit `CALL_GAS`, an alive-check on the kept valid row); the registry accepts exactly one word 1, refuses exactly one word 0, and falls back on any revert or other return to the holder's entry for that path, with the hold on every verify-only call.
**Status.** BUILT on EVM: `4f643c791` (`UAStore.voCall`, the fallback), `de05b0789` (the verifiers). UNAUDITED.
**Why.** A removed, moved or repriced precompile no longer locks a holder's funds in tokens bound to a later generation; the holder keeps its software path (ARCH-POS-0018).
**Cost if wrong.** A caller able to force a fallback gains only the holder's (sound) path at more gas; an operation dearer than the consumer reserve fails while the precompile gives no answer.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R4, P2, P3, P10, P20; M7).
