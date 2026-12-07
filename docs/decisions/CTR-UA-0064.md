### CTR-UA-0064 — A later generation deploys over the book's latest, refused by name before broadcast; the probe re-run after upgrades
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0064 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0064).) `DeployUAGen.s.sol` (`UA_GEN_BOOK`) deploys generation n + 1 over the book's latest: `GEN_NOT_LATEST` (owner override only), `GEN_DEPTH`, `GEN_WALK_MISMATCH`, `GEN_TX_CAP_UNKNOWN`, `GEN_TX_CAP_MISMATCH`, `GEN_PQZ_OMITTED` (owner override only), `GEN_KEY_FORM_IMPOSSIBLE`, `GEN_VERIFY_ONLY_NO_PRECOMPILE`, `GEN_PQZ_DEBIT_BOUND`, `GEN_DIFFERENTIAL_MISMATCH`; the cap probe `script/tx_gas_cap.py`; the differential probe `script/pq_verifiers.py differential`, re-run after every client upgrade; the book fields; generation 1 carries the line's views and `txGasCap`.
**Status.** BUILT: `53d4ad79d` (local anvil run: gen 1, 2, 3 read back, a stale book `GEN_NOT_LATEST`). Not built: `pq_verifiers.py` building the verify-only verifiers on a chain; an ordinary new kind in the later-generation mode. UNAUDITED.
**Why.** What binds a later generation to the chain's real line is the deploy's walk check against the book; a precompile is client code that a deployed verifier cannot follow.
**Cost if wrong.** A wrong predecessor or library is trusted completely by every later generation (CTR-UA-0072).
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R7, W5, X1, P18, M9, P15, P16).

Controller calls (owner auto-run 2026-11-19, not owner rulings): the cap probe is wired in `deploy.sh evm`, the runner of `deploy_batch.py`, not inside `deploy_batch.py` (a receipts and fee checker).
