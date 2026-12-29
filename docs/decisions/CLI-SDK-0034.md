### CLI-SDK-0034 — Before signing, the SDK checks that the target's registry generation knows every derived UA named
- old: — · status: current · owner: yes · date: 2026-11-24 · normative: clients/scaas-sdk.md#CLI-SDK-0034 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0034).)
- The SDK checks the signer, the receivers and the role holders by `kindOf` on the target's env registry before
  signing.
- An unknown UA is refused with a named error naming the UA, the generation and the way out: register there too, or
  use another UA or a native address.
- Wallets register a new UA in the oldest generation in use that supports its kind.

**Status.** BUILT on EVM for a receiver (`5f400f90d`, `20eef92a5`, `4306e94bc`; UNAUDITED): every operation that
credits a UA in the clear asks for it before it is signed, and a proof-carrying one before its proof, what its contract
entry asks and no more (`ReceiverUnregistered`, `ReceiverKindNotAccepted`; the entries are listed in the normative
text), on the registry of the contract whose transfer credits it, that generation and the ones before it (plan Task
36c). SPECIFIED: the signer and the role holders; the refusal's naming of the UA, the generation and the way out.
**Why.** [CTR-UA-0073](../contracts/accounts.md#CTR-UA-0073): the contract refuses such a call anyway. The SDK says why before the user signs.
**Cost if wrong.** A refused transaction after signing, and a user who does not know why.
**Source.** Owner 2026-11-24: record it.
