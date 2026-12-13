### CTR-UA-0061 — A verify-only verifier may use a later precompile only for the same scheme, message and key
- old: — · status: current · owner: no · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0061 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0061).) Eligible: only the call shape differs (key form 0), or a key form derivable per call within the cap, or for ML-DSA the holder's complete cache (form 1); never a different algorithm (HashML-DSA, a mandatory context, Falcon FIPS 206 final ≠ v1.2), which is a new kind version.
**Status.** BUILT for ML-DSA (`de05b0789`: EIP-8355 layout under form 0, the holder's EIP-8051 parts under form 1). UNAUDITED.
**Why.** A gen-1 signature must verify unchanged; what separates the cases is evidence (CTR-UA-0062), not the EIP's text.
**Cost if wrong.** A precompile for another algorithm would refuse every existing signature (liveness) or, if laxer, accept forgeries.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (§6, a proposal within R3 and P1).
