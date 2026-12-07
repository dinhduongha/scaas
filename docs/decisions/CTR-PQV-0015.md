### CTR-PQV-0015 — What proves PqChat's behaviour unchanged by the shared base
- old: — · status: current · owner: no · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0015 · superseded-by: —

**Rule.** Controller call (VC6): with no test, pin or vector edited, PqChat's layout pin, typehash pins and vectors, ABI (`internalType` included) and `interfaceId`, every per-operation gas row, every PqChat test, the node's PqChat allow-list test and 55 of 55 mutants hold (the mutant script re-pointed, with an old line → new line table); only the release-size pins move, with old → new figures; PqChat is redeployed and verified at the next reset. Open: O2 in the spec §14.
**Why.** Bytecode moves when code moves; behaviour must not. The 15 mutants added after the Fable fixes guard exactly the moved code.
**Cost if wrong.** If the ±500 tolerance does not hold the copy path is taken.
**Source.** controller, 2026-11-17, and the Fable review of the same day (F9); spec `superpowers/specs/2026-11-17-pqvault.md` §4.2. Status: BUILT `fcdd83a7e`:
every item held, 55 of 55 mutants killed before and after; `runs/2026-11-17-pqvault-summary.txt`.

Change (owner 2026-11-17, on the pqvault spec §14; status: SPECIFIED): **O2 (a)**: the owner confirms that the release-size pins may move with old → new figures, behavioural pins frozen, 55 of 55 mutants, the claim worded "behaviour unchanged".
