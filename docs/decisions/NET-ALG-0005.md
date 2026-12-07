### NET-ALG-0005 — Algorand: Puya apps pinned by artifacts.json; localnet on future consensus
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0005 · superseded-by: —

**Rule.** Apps in Algorand Python (Puya; controller call accepted by the owner): puyapy 5.10.1, algorand-python 4.0.0,
py-algorand-sdk 2.12.0, algod 5.0.5. Pre-flight ruling 7 (with the Task 11 pre-flight): `artifacts.json` maps each
program to `{approval_sha512_256, clear_sha512_256}`, the router entry adding the executor prefix and suffix; `test.sh
algorand` fails when the committed file differs from a fresh build; `devnet.sh algorand up|down` (algod 2 GB, other
containers 512 MB, pinned digests); the localnet runs `future` consensus (AlgoKit parity). Status: BUILT
(`b9e758d8`; artifacts updated by each app task).
**Why.** The deploy gate and the node compare deployed programs with the built ones (spec §4.9).
**Cost if wrong.** A consensus change on a customer chain (args, logs, budget) moves the measured caps.
**Source.** spec §0, §7; near-algorand Task 11 report; ledger pre-flight ruling 7.
