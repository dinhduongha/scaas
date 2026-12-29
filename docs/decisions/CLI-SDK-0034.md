### CLI-SDK-0034 — Before signing, the SDK checks that the target's registry generation knows every derived UA named
- old: — · status: current · owner: yes · date: 2026-11-24 · normative: clients/scaas-sdk.md#CLI-SDK-0034 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0034).)
- The SDK checks the signer, the receivers and the role holders by `kindOf` on the target's env registry before
  signing.
- An unknown UA is refused with a named error naming the UA, the generation and the way out: register there too, or
  use another UA or a native address.
- Wallets register a new UA in the oldest generation in use that supports its kind.

**Status.** SPECIFIED.
**Why.** [CTR-UA-0073](../contracts/accounts.md#CTR-UA-0073): the contract refuses such a call anyway. The SDK says why before the user signs.
**Cost if wrong.** A refused transaction after signing, and a user who does not know why.
**Source.** Owner 2026-11-24: record it.
