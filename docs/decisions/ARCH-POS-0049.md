<a id="ARCH-POS-0049"></a>
### ARCH-POS-0049 — A payment is found from contract state; an event or log is an index aid
- old: — · status: current · owner: yes · date: 2026-12-27 · normative: decisions/ARCH-POS-0049.md#ARCH-POS-0049 · superseded-by: —

**Rule.** Whoever is a party to a payment (the payer, each payee, the tax account's holder, a fee payee, the auditor
of the payment) finds it by views of contract state alone, starting from what that party already holds in state: its
own account, its pending credit or its place in a list. From there the views give the payment's reference, its sender
and counter, its legs and ciphertexts, and the terms it was proven against (the tax terms, the public rate and the
verifier fee in force at its landing, kept when a setter changes them later). A record made for an order names what
the order named (`orderId`, `documentHash` when one was given, the `reasonRef` of its revocation). An event or log is
an index aid: every value in one is also in state, and no reader needs one, because a node may truncate logs and
history. **One exception, for a proof only, never a ciphertext:** where no other way exists a proof may live outside
state (an event or log, off chain, or the store of a cheap chain), read from a source that needs no trust because the
reader verifies it against words of current state before any key is used. **Scope.** The rule holds on every chain
family; what each kind of credit and record stores, and what is still found only through an event, is listed in [the
spec](../superpowers/specs/2026-12-27-payment-from-state.md). A reference of that list which the owner has not ruled
stays as built until he does. **Status.** BUILT, UNAUDITED, on the EVM: the contracts, `zether-prover`, `ua-rs`,
`clientkeys`, the SDK with its CLI, the verifier service and the node. Not built: a verifier service's store of link
proofs as one more source a reader may ask ([VS-0027](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0027));
no other chain family has a credit or a record the rule speaks of yet (the spec's §8). **Why.** A payee that
learns the sender or the reference of a credit only from an event loses it on a node that prunes logs, and an auditor
or a seller that needs the terms of an earlier payment cannot rebuild them from the state of today. Ciphertexts were
already held in state by the rule "never lose ciphertext"; this rule does the same for what names a payment. **Cost if
wrong.** A payment that its payee cannot attribute, a tax amount no one can check against its rate, or a forced
transfer whose order cannot be named, on every node that does not serve old logs. **Source.** Owner 2026-12-27: a
payment is found from contract state, never only through an event or log, since nodes may truncate them; old tax terms
stay in state when a class changes (this reverses Z-R13 of 2026-12-22); an order record stores `orderId`, an optional
`documentHash` and the revocation's `reasonRef`; a proof, and only a proof, may live outside state when no other way
exists, and what an auditor or an operator keeps of it is its own business; the verifier fee keeps its versions as the
tax words do, so the fee of every landing comes from state and the option `NONE_FEE` of 2026-12-22 (R28) is removed;
on an `OFFCHAIN` token a pool link's record keeps the hash of its proof; a shield names its payer in state, and on
Zether its amount, at one new word a shield; the latest reference of a freeze, an unfreeze, a pause, an unpause, an
operator transfer, a pool exclusion and `disableWrap` is kept, one word a subject, without history.