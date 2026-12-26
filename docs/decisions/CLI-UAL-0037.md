### CLI-UAL-0037 — Requirement 7: nothing back
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0037 · superseded-by: —

**Why.** Every outward action after a decryption is a signal; ARCH-POS-0013 covers success, failure, timing and later actions.
**Status.** SPECIFIED; reviewable in a layer's code, not tested by a probe in the reference layers.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §1, §4.2.
Change (2026-12-27, controller call under ARCH-POS-0013; owner: no, the owner may override; status: SPECIFIED): requirement 7 covers the next run too. A refusal after a key was used is final for that run and never the ground for a request, in that run or a later one; a flag, a list or a checkpoint kept in the store that changes what is asked next counts as a request. In `ua-rs` the public checks are a call that takes no key, whose failure may lead to a request, and after the key there is one refusal. Found by the review of the pools' reads: a scan marked to start again where a word of the wallet's did not read (the PQZ pool's branch), and a Zether pool scan that ends uncommitted on a spend record refused after its match (`dev`). Normative: [ua-libraries.md](../clients/ua-libraries.md#CLI-UAL-0037); the pools' rules are PQP-0117 and ZAP-0078, their Changes of this day.
