// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// CTR-MTX-0027 on TON: what the relay-fee router (relayfee.tolk) and its one-shot executor (relay-executor.tolk) share:
// the relay messages, the fee pricing and the executor's storage (the router derives executor addresses from it).
// Ported 1:1 from legacy/tact/contracts/relayfee.tact.
tolk 1.5

import "@stdlib/gas-payments"
import "common"

/// Layout (Tact's split, kept): `op target ^code ^data ^[^call salt payWallet ^payOp ^payAuth payStateInit:Maybe^ master deadline]`.
struct (0x5b0a1d30) RelayCall {
    target: address
    targetInit: ContractState
    tail: Cell<RelayCallTail>
}

struct RelayCallTail {
    call: cell
    salt: uint256
    payWallet: address
    payOp: cell
    payAuth: cell
    payStateInit: cell?
    master: address
    deadline: uint32
}

/// Anyone: after `deadline` refunds a funded escrow (drops an unfunded one); at any time re-sends a settlement whose
/// transfer bounced.
struct (0x5b0a1d31) RelayRefund {
    from: address
    ref: uint256
}

/// Router -> executor (deploys it): send `call` to `target`, then the probe. Layout (Tact's split): `… callMin ^[keep]`.
struct (0x5b0a1d33) RelayExec {
    ref: uint256
    target: address
    call: cell
    relayer: address // who gets the executor's TON that arrives after the outcome (a revoke-cancel's late excess)
    callMin: coins // the least TON the call carries (callFloor, or the served entry's own floor if higher)
    tail: Cell<RelayExecTail>
}

struct RelayExecTail {
    keep: coins // what the executor keeps after the call and the probe (its gas, the report, the settlement)
}

/// Executor -> target, right after the call; the target refuses it (its bounce marks the end of the call's replies).
struct (0x5b0a1d32) RelayProbe {
    queryId: uint64
}

/// Executor -> router: the call's outcome.
struct (0x5b0a1d34) RelayOutcome {
    from: address
    ref: uint256
    ok: bool
}

/// CTR-MTX-0027 event: the escrow went to `payee` (the relayer, open mode). Layout (Tact's split): `ref target token ^[payer payee amount]`.
struct (0x9b1c0d05) RelayFeePaid {
    ref: uint256
    target: address
    token: address
    tail: Cell<RelayFeePaidTail>
}

struct RelayFeePaidTail {
    payer: address
    payee: address
    amount: coins
}

/// The escrow went back to the payer (`amount` 0: the payment never arrived, nothing was escrowed). `relayer` = the
/// relayer of that escrow, so a node only counts the outcome of its own relay (T16 fix 2).
struct (0x9b1c0d06) RelayFeeRefunded {
    ref: uint256
    payer: address
    relayer: address
    amount: coins
}

const MAX_CELLS = 1024 // the largest message tree priced (a larger call is refused, exit 8)
// Gas units per step: about ×2 the largest use measured in @ton/sandbox 0.45.0 under Tolk 1.5.0 (round ton-tolk; the
// whole suite with tests/gas-probe.ts, vectors/ton-gas-probe.jsonl: RelayCall 50.0 k (a call of MAX_CALL_CELLS = 64
// cells; 44.3 k before that bound, review T-1), notification 16.6 k, outcome 16.2 k / RelayRefund 15.6 k, wallet
// transfer 6.5 k / internal 11.9 k, executor start 16.1 k (64 cells; 11.7 k before), its bounce 5.5 k, the target's
// probe refusal 1.1 k), rounded up to 1,000. Tact's measurements were 61.5 k, 31.7 k, 23.6 k, 9.8 k / 12.1 k, 16.1 k,
// 6.8 k, 2.3 k. Prices come from the config at run time. The release case of tests/relayfee.spec.ts holds each step
// under its constant.
const ROUTER_CALL_GAS = 100000 // RelayCall (grows with the call, bounded at 64 cells); 89000 before the bound, Tact 120000
const ROUTER_NOTE_GAS = 34000 // JettonNotification -> executor deploy; Tact 64000
const ROUTER_SETTLE_GAS = 33000 // RelayOutcome / RelayRefund, with its transfer; Tact 48000
const WALLET_GAS = 24000 // one jetton wallet step of a transfer; Tact 25000
const EXEC_GAS = 33000 // the executor's start (grows with the call); 24000 before the bound, Tact 32000
const EXEC_BOUNCE_GAS = 11000 // the executor's bounce handlers and report; Tact 14000
const PROBE_GAS = 3000 // the target refusing the probe; Tact 10000

fun gasFee(g: int): int {
    return calculateGasFee(BASECHAIN, g);
}

/// Forward fee of a message whose body (and init) is `c`, plus one header cell.
fun fwdOf(c: cell): int {
    val (cells, bits, refs) = c.calculateSizeStrict(MAX_CELLS);
    return calculateForwardFee(BASECHAIN, bits + 1023, cells + 1);
}

/// Forward fee of a one-cell message (a probe, an ack, a report, a bounce).
fun fwd1(): int {
    return calculateForwardFee(BASECHAIN, 1023, 1);
}

/// The probe: the target's refusal, its bounce, the executor's handling of the bounce (its forward fee paid apart).
fun probeValue(): int {
    return gasFee(PROBE_GAS + EXEC_BOUNCE_GAS) + fwd1();
}

/// The least TON the executor starts with: the call (at least `callMin`) and its forward fee, the probe, `keep`.
fun execStart(call: cell, callMin: int, keep: int): int {
    return fwdOf(call) + callMin + probeValue() + fwd1() + keep;
}

// ------------------------------------------------------------------ the executor's storage

/// Data of the executor of (router, payer, salt): fixed at deploy, so its address follows from the three.
/// `live` is set by its one `RelayExec` (Tact: `target != null`).
struct ExecutorStorage {
    router: address
    from: address
    salt: uint256
    live: Cell<ExecLive>?
}

struct ExecLive {
    ref: uint256
    digest: uint256 // the MetaOp the served entry acknowledges
    probe: uint64
    acked: bool
    done: bool
    parties: Cell<ExecParties>
}

struct ExecParties {
    target: address
    relayer: address
}

fun executorAt(code: cell, router: address, from: address, salt: int): AutoDeployAddress {
    val data: ExecutorStorage = { router, from, salt, live: null };
    return { stateInit: { code, data: data.toCell() } };
}
