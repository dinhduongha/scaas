// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// CTR-MTX-0027 on TON (spec §7.2 TON row): the relay-fee escrow router. TON has no cross-contract atomicity, so the
// payer's router-bound payment moves into escrow first (keyed by (payer, ref)), a one-shot executor then sends the
// call, and the escrow settles on a positive acknowledgment (T16 fix 1, controller call 2026-10-28):
// - targets are SCaaS contracts of a fixed code set only (the jetton wallet, the Mandate): the RelayCall carries the
//   target's StateInit, whose address must be the target and whose code hash must be one of ours; the call must be a
//   served fee-less entry (wallet `set_key` / `revoke`, Mandate owner `revoke`). Anything else is refused before escrow.
// - a served entry sends `RelayAck { digest }` to its sender at the end of a successful handling; a failed action
//   phase sends no message at all, so the ack proves compute and action ran;
// - the executor sends the call and right after it a bounceable probe. TON delivers one account pair's messages in
//   order: the ack (in the call's transaction) comes before the probe's bounce (a later transaction). Probe bounce
//   after an ack -> release to the relayer; probe bounce without one, or the call's bounce -> refund to the payer;
//   no outcome by `deadline` -> anyone's RelayRefund refunds. Refund wins whenever success is not proven.
// Every TON amount is priced from the chain's config at the time (compute, forward and storage fees), only gas units
// and message sizes are constants. Release and refund are exclusive; a settlement transfer that bounces restores the
// escrow so it can be settled again. No admin, no code upgrade: the router's code and its code set are fixed at deploy.
// Ported 1:1 from legacy/tact/contracts/relayfee.tact (`ScaasRelayFee`).
tolk 1.5

import "@stdlib/gas-payments"
import "common"
import "relay-shared"

const STAGE_PAYING = 0
const STAGE_FUNDED = 1
const STAGE_RELEASE_OWED = 2 // the release transfer bounced: RelayRefund sends it again
const STAGE_REFUND_OWED = 3 // the refund transfer bounced: RelayRefund sends it again

// Exit codes (stable; 72x are Mandate's, 73x the DEX's).
const E_RELAY_SHAPE = 741 // not the router-bound pay for this call, or not a served SCaaS target / entry
const E_RELAY_PENDING = 742 // (payer, ref) already escrowed, or the payer wallet has a payment in flight
const E_RELAY_DEADLINE = 743 // deadline not in (now, now + RELAY_TIMEOUT]
const E_RELAY_UNKNOWN = 744 // no escrow for (payer, ref)
const E_RELAY_EARLY = 745 // RelayRefund of a funded escrow before the deadline

const RELAY_TIMEOUT = 3600 // the latest deadline a RelayCall may set, seconds after it arrives
// The largest served call, in distinct cells (an honest one with a W5R1 StateInit is 29): the router and the executor
// walk the call several times, so its size bounds their gas; above it the gas constants would not hold (review T-1).
const MAX_CALL_CELLS = 64
const SETTLE_RING = 16 // settlements kept to undo on a bounce (it arrives in the next transaction)

struct Escrow {
    from: address
    ref: uint256
    target: address
    call: cell
    salt: uint256
    master: address
    relayer: address
    amount: coins
    deadline: uint32
    stage: uint8
    callMin: coins
}

// An escrow is 1,868 bits at most: stored as two cells.
struct EscrowCell {
    from: address
    ref: uint256
    target: address
    stage: uint8
    deadline: uint32
    amount: coins
    call: cell
    more: Cell<EscrowMore>
}

struct EscrowMore {
    salt: uint256
    master: address
    relayer: address
    callMin: coins
}

fun Escrow.pack(self): Cell<EscrowCell> {
    val more: EscrowMore = { salt: self.salt, master: self.master, relayer: self.relayer, callMin: self.callMin };
    val c: EscrowCell = {
        from: self.from, ref: self.ref, target: self.target, stage: self.stage, deadline: self.deadline,
        amount: self.amount, call: self.call, more: more.toCell(),
    };
    return c.toCell();
}

fun Cell<EscrowCell>.unpack(self): Escrow {
    val c = self.load();
    val m = c.more.load();
    return {
        from: c.from, ref: c.ref, target: c.target, call: c.call, salt: m.salt, master: m.master,
        relayer: m.relayer, amount: c.amount, deadline: c.deadline, stage: c.stage, callMin: m.callMin,
    };
}

/// The code set, fixed at deploy (controller call D1): the jetton wallet by hash and depth (wallet addresses) and by
/// size (a recipient wallet's deploy is priced from it), the Mandate by hash, the executor in full (deployed here).
struct RouterCodes {
    wallet: WalletCodeRef
    walletCells: uint32
    walletBits: uint32
    mandateHash: uint256
    executorCode: cell
}

struct Router {
    escrows: map<uint256, Cell<EscrowCell>>
    busy: map<address, uint256> // payer wallet -> escrow key while its payment is in flight (its bounce names no ref)
    settling: map<uint64, Cell<EscrowCell>> // recent settlement transfers by queryId, to restore on a bounce
    settled: uint64
    codes: Cell<RouterCodes>
}

fun Router.load() {
    return Router.fromCell(contract.getData());
}

fun Router.save(self) {
    contract.setData(self.toCell());
}

struct CodeSet {
    wallet: int
    mandate: int
}

/// The whole code set fixed at deploy (review T-4): what a deployer checks against `node scripts/codes.js`.
struct FullCodeSet {
    walletHash: int
    walletDepth: int
    walletCells: int
    walletBits: int
    mandateHash: int
    executorHash: int
}

struct Budget {
    forward: int // the payment's forwardTon: the executor's whole budget
    value: int // the least TON the RelayCall carries
}

fun escrowKey(from: address, ref: int): int {
    return beginCell().storeAddress(from).storeUint(ref, 256).endCell().hash();
}

/// `keccak256("scaas.relayfee" ‖ global id:int32 ‖ target workchain:int8 ‖ target hash:uint256 ‖ cellHash(call) ‖ salt)`.
/// The call's representation hash covers every ref (keccakSnake would follow the first ref only); the
/// payer-signed `salt` (committed through `payRef`) makes two relays of the same call distinct payments.
fun relayRef(target: address, call: cell, salt: int): int {
    val (wc, hash) = target.getWorkchainAndHash();
    return keccakSnake(beginCell()
        .storeSlice("scaas.relayfee".literalSlice())
        .storeInt(globalId(), 32)
        .storeInt(wc, 8)
        .storeUint(hash, 256)
        .storeUint(call.hash(), 256)
        .storeUint(salt, 256)
        .toSlice());
}

/// The TON a call carries: the largest compute fee of a basechain transaction (config param 21: gas_limit at the
/// current prices), then its bounce and the executor's handling of it.
fun callFloor(): int {
    var s = configParam(21);
    if (s.preloadUint(8) == 0xd1) {
        s.skipBits(8 + 128); // gas_flat_pfx flat_gas_limit flat_gas_price, then the prices
    }
    s.skipBits(8 + 64); // gas_prices#dd / gas_prices_ext#de, gas_price
    return gasFee(s.loadUint(64)) + fwd1() + gasFee(EXEC_BOUNCE_GAS);
}

/// One settlement transfer out of the router's jetton wallet: the router's step, the jetton wallet's own floor
/// (`MIN_TRANSFER_TON`), two wallet steps and the recipient wallet's deploy.
fun RouterCodes.settleValue(self): int {
    return MIN_TRANSFER_TON + gasFee(ROUTER_SETTLE_GAS + 2 * WALLET_GAS) + 2 * fwd1() +
           calculateForwardFee(BASECHAIN, self.walletBits + 1023, self.walletCells + 1) + 1;
}

/// What the executor keeps after sending the call and the probe: its own start, the report, the settlement (priced by
/// the router and passed in `RelayExec`, so the executor's code carries no wallet code).
fun RouterCodes.execKeep(self): int {
    return gasFee(EXEC_GAS) + fwd1() + self.settleValue();
}

/// The call's TON: `callFloor`, or more where the served entry's own floor is higher (the wallet's `SignedOp` wants
/// `MIN_SIGNED_OP_TON` plus the call's `forwardTon`, which a revoke's cancel carries on; the Mandate's `2 · MANDATE_GAS`).
fun RouterCodes.callMinOf(self, init: ContractState, call: cell): int {
    val h = init.code.hash();
    var own = h == self.mandateHash ? 2 * MANDATE_GAS : 0;
    val s = call.beginParse();
    if (h == self.wallet.hash && s.remainingBitsCount() >= 32 && s.preloadUint(32) == 0x5b0a1d01) { // else refused by servedCall
        own = MIN_SIGNED_OP_TON + SignedOp.fromCell(call).tail.load().forwardTon;
    }
    return max(callFloor(), own);
}

fun RouterCodes.executorOf(self, from: address, salt: int): AutoDeployAddress {
    return executorAt(self.executorCode, contract.getAddress(), from, salt);
}

/// The router's own rent for one escrow over its longest life, kept from each relay so the router never freezes.
fun storageKeep(call: cell): int {
    val (cells, bits, refs) = call.calculateSizeStrict(MAX_CELLS);
    return calculateStorageFee(BASECHAIN, RELAY_TIMEOUT, bits + 8 * 1023, cells + 8);
}

/// Priced from the RelayCall's own message sizes and the config at the time (the getter `get_relay_value` runs it on
/// the body the relayer is about to send).
fun RouterCodes.relayBudget(self, msg: RelayCall, t: RelayCallTail, extra: int): Budget {
    val eData: ExecutorStorage = { router: contract.getAddress(), from: msg.target, salt: 0, live: null };
    val exec: RelayExec = { ref: 0, target: msg.target, call: t.call, relayer: msg.target, callMin: 0, tail: RelayExecTail { keep: 0 }.toCell() };
    val deploy = fwdOf(exec.toCell()) + fwdOf(self.executorCode) + fwdOf(eData.toCell());
    val forward = max(extra, deploy + gasFee(ROUTER_NOTE_GAS) + execStart(t.call, self.callMinOf(msg.targetInit, t.call), self.execKeep()));
    val pay: SignedOp = {
        op: t.payOp,
        auth: t.payAuth,
        tail: SignedOpTail { params: null, stateInit: t.payStateInit, responseDestination: msg.target, forwardTon: forward, matchWith: 0 }.toCell(),
    };
    return { forward, value: forward + MIN_SIGNED_OP_TON + gasFee(ROUTER_CALL_GAS) + fwdOf(pay.toCell()) + storageKeep(t.call) };
}

/// The target is a SCaaS contract of our code set (its StateInit derives its address), and the call one of its
/// served fee-less entries, its excess back to the executor (the relayer's TON), never a router-bound op (R18).
fun RouterCodes.servedCall(self, msg: RelayCall, t: RelayCallTail, from: address) {
    val (_c, _b, _r, small) = t.call.calculateSize(MAX_CALL_CELLS);
    assert (small) throw E_RELAY_SHAPE;
    val target: AutoDeployAddress = { stateInit: msg.targetInit };
    assert (target.calculateAddress() == msg.target) throw E_RELAY_SHAPE;
    val code = msg.targetInit.code.hash();
    val wallet = code == self.wallet.hash;
    assert (wallet || code == self.mandateHash) throw E_RELAY_SHAPE;
    val s = t.call.beginParse();
    assert (s.remainingBitsCount() >= 32 && s.preloadUint(32) == 0x5b0a1d01) throw E_RELAY_SHAPE;
    val so = SignedOp.fromCell(t.call);
    val m = parseMetaOp(so.op);
    val bound = m.relayer;
    assert (!(bound != null && bound == contract.getAddress())) throw E_RELAYER; // NULL-R3
    assert ((m.op == OP_REVOKE || (wallet && m.op == OP_SET_KEY)) &&
            so.tail.load().responseDestination == self.executorOf(from, t.salt).calculateAddress()) throw E_RELAY_SHAPE;
}

/// The router's own TON stays: what a message costs (its gas, its events, its sends) comes out of that message.
fun keepOwn(value: int) {
    reserveToncoinsOnBalance(contract.getOriginalBalance() - value, RESERVE_MODE_EXACT_AMOUNT);
}

/// A transfer out of our jetton wallet `wallet`, on what is left of the incoming message's TON (after `keepOwn`).
fun transfer(wallet: address, to: address, amount: int, response: address, queryId: int) {
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: 0,
        dest: wallet,
        body: JettonTransfer {
            queryId,
            amount,
            destination: to,
            responseDestination: response,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: emptyForwardPayload(),
        },
    }).send(SEND_MODE_CARRY_ALL_BALANCE);
}

fun Router.settle(mutate self, codes: RouterCodes, value: int, e: Escrow, release: bool, response: address) {
    keepOwn(value);
    var x = e;
    x.stage = release ? STAGE_RELEASE_OWED : STAGE_REFUND_OWED;
    self.settled += 1;
    var kept = x;
    kept.call = createEmptyCell(); // a restore needs no call: the ring holds only what a re-sent settlement uses (rent)
    self.settling.set(self.settled, kept.pack());
    if (self.settled > SETTLE_RING) {
        self.settling.delete((self.settled - SETTLE_RING) as uint64);
    }
    val wallet = codes.wallet.addressOf(contract.getAddress(), x.master);
    if (release) {
        emitLog(RelayFeePaid {
            ref: x.ref, target: x.target, token: x.master,
            tail: RelayFeePaidTail { payer: x.from, payee: x.relayer, amount: x.amount }.toCell(),
        });
        transfer(wallet, x.relayer, x.amount, response, self.settled);
    } else {
        emitLog(RelayFeeRefunded { ref: x.ref, payer: x.from, relayer: x.relayer, amount: x.amount });
        transfer(wallet, x.from, x.amount, response, self.settled);
    }
}

type RouterMessage = RelayCall | JettonNotification | RelayOutcome | RelayRefund

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return; // deploy / TON top-up
    }
    val msg = RouterMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var r = Router.load();
    val codes = r.codes.load();
    match (msg) {
        RelayCall => {
            val t = msg.tail.load();
            val m = parseMetaOp(t.payOp);
            val ref = relayRef(msg.target, t.call, t.salt);
            val bound = m.relayer;
            val toUs = bound != null && bound == contract.getAddress(); // NULL-R2
            assert (m.op == OP_PAY && m.payRef == ref && m.lane == payLane(ref) && m.nonce == 0 && toUs &&
                    m.to == contract.getAddress() && m.amount > 0 &&
                    t.payWallet == codes.wallet.addressOf(m.from, t.master)) throw E_RELAY_SHAPE;
            codes.servedCall(msg, t, m.from);
            assert (t.deadline > blockchain.now() && t.deadline <= blockchain.now() + RELAY_TIMEOUT) throw E_RELAY_DEADLINE;
            val key = escrowKey(m.from, ref);
            assert (!r.escrows.exists(key as uint256) && !r.busy.exists(t.payWallet)) throw E_RELAY_PENDING;
            val b = codes.relayBudget(msg, t, m.extra);
            assert (in.valueCoins >= b.value) throw E_VALUE;
            val e: Escrow = {
                from: m.from,
                ref,
                target: msg.target,
                call: t.call,
                salt: t.salt,
                master: t.master,
                relayer: in.senderAddress,
                amount: m.amount,
                deadline: t.deadline,
                stage: STAGE_PAYING,
                callMin: codes.callMinOf(msg.targetInit, t.call),
            };
            r.escrows.set(key as uint256, e.pack());
            r.busy.set(t.payWallet, key as uint256);
            r.save();
            // Keep this escrow's rent; everything else of the relay's TON goes on with the payment.
            reserveToncoinsOnBalance(contract.getOriginalBalance() - in.valueCoins + storageKeep(t.call), RESERVE_MODE_EXACT_AMOUNT);
            // CTR-MTX-0026: params = null (a non-null params on OP_PAY is a pay-meta).
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: t.payWallet,
                body: SignedOp {
                    op: t.payOp,
                    auth: t.payAuth,
                    tail: SignedOpTail {
                        params: null,
                        stateInit: t.payStateInit,
                        responseDestination: in.senderAddress,
                        forwardTon: b.forward,
                        matchWith: 0,
                    }.toCell(),
                },
            }).send(SEND_MODE_CARRY_ALL_BALANCE);
        }
        // The payment arrives through the router's own jetton wallet of the escrow's token. Never throw: anything that
        // is not an escrow payment is handed back to its sender.
        JettonNotification => {
            var body = forwardBody(msg.forwardPayload);
            if (body.remainingBitsCount() == 288 && body.remainingRefsCount() == 0 && body.preloadUint(32) == PAY_TAG) {
                body.skipBits(32);
                val key = escrowKey(msg.sender, body.loadUint(256));
                val found = r.escrows.get(key as uint256);
                if (found.isFound) { // NULL-R4
                    var x = found.loadValue().unpack();
                    if (x.stage == STAGE_PAYING && msg.amount == x.amount &&
                        in.senderAddress == codes.wallet.addressOf(contract.getAddress(), x.master)) {
                        x.stage = STAGE_FUNDED;
                        r.escrows.set(key as uint256, x.pack());
                        r.busy.delete(codes.wallet.addressOf(x.from, x.master));
                        r.save();
                        createMessage({
                            bounce: BounceMode.NoBounce,
                            value: 0,
                            dest: codes.executorOf(x.from, x.salt),
                            body: RelayExec {
                                ref: x.ref,
                                target: x.target,
                                call: x.call,
                                relayer: x.relayer,
                                callMin: x.callMin,
                                tail: RelayExecTail { keep: codes.execKeep() }.toCell(),
                            },
                        }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                        return;
                    }
                }
            }
            // A plain transfer, a payment whose escrow timed out, a foreign wallet: only a real wallet of ours moves
            // anything, and then exactly what it just received.
            if (msg.amount > 0) {
                keepOwn(in.valueCoins);
                transfer(in.senderAddress, msg.sender, msg.amount, msg.sender, 0);
            }
        }
        RelayOutcome => {
            val key = escrowKey(msg.from, msg.ref);
            val found = r.escrows.get(key as uint256);
            if (!found.isFound) { // NULL-R8: settled already (exclusive)
                return;
            }
            val e = found.loadValue().unpack();
            if (e.stage != STAGE_FUNDED || in.senderAddress != codes.executorOf(msg.from, e.salt).calculateAddress()) {
                return; // settled already (exclusive), or not our executor
            }
            r.escrows.delete(key as uint256);
            r.settle(codes, in.valueCoins, e, msg.ok, e.relayer);
            r.save();
        }
        // Anyone. A funded escrow after its deadline goes back to the payer; an unfunded entry is dropped; a settlement
        // whose transfer bounced is sent again (any time).
        RelayRefund => {
            val key = escrowKey(msg.from, msg.ref);
            val found = r.escrows.get(key as uint256);
            assert (found.isFound) throw E_RELAY_UNKNOWN; // NULL-R9
            val x = found.loadValue().unpack();
            if (x.stage == STAGE_PAYING) {
                assert (blockchain.now() >= x.deadline) throw E_RELAY_EARLY;
                r.escrows.delete(key as uint256);
                val w = codes.wallet.addressOf(x.from, x.master);
                val b = r.busy.get(w);
                if (b.isFound && b.loadValue() == key) { // NULL-R10: only this escrow's own in-flight mark
                    r.busy.delete(w);
                }
                r.save();
                keepOwn(in.valueCoins);
                emitLog(RelayFeeRefunded { ref: x.ref, payer: x.from, relayer: x.relayer, amount: 0 });
                sendExcesses(in.senderAddress, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
                return;
            }
            assert (x.stage != STAGE_FUNDED || blockchain.now() >= x.deadline) throw E_RELAY_EARLY;
            assert (in.valueCoins >= codes.settleValue()) throw E_VALUE;
            r.escrows.delete(key as uint256);
            r.settle(codes, in.valueCoins, x, x.stage == STAGE_RELEASE_OWED, in.senderAddress);
            r.save();
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    var r = Router.load();
    if (b.remainingBitsCount() >= 32 + 64 && b.preloadUint(32) == 0x0f8a7ea5) {
        // A settlement transfer our wallet refused: the escrow comes back, owed, until a RelayRefund sends it again.
        b.skipBits(32);
        val q = b.loadUint(64);
        val found = r.settling.get(q as uint64);
        if (!found.isFound) { // NULL-R5
            return;
        }
        val e = found.loadValue().unpack();
        if (in.senderAddress != r.codes.load().wallet.addressOf(contract.getAddress(), e.master)) {
            return;
        }
        r.settling.delete(q as uint64);
        r.escrows.set(escrowKey(e.from, e.ref) as uint256, e.pack());
        r.save();
        return;
    }
    // The payment's SignedOp bounced at the payer wallet: nothing was escrowed.
    val k = r.busy.get(in.senderAddress);
    if (!k.isFound) { // NULL-R6
        return;
    }
    val key = k.loadValue();
    r.busy.delete(in.senderAddress);
    val found = r.escrows.get(key);
    if (found.isFound) { // NULL-R7
        val e = found.loadValue().unpack();
        if (e.stage == STAGE_PAYING) {
            r.escrows.delete(key);
            r.save();
            keepOwn(in.valueCoins);
            emitLog(RelayFeeRefunded { ref: e.ref, payer: e.from, relayer: e.relayer, amount: 0 });
            sendExcesses(e.relayer, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
            return;
        }
    }
    r.save();
}

// ------------------------------------------------------------------ getters

get fun get_relay_ref(target: address, call: cell, salt: int): int {
    return relayRef(target, call, salt);
}

/// The executor of a (payer, salt): the sender the target sees, and the call's required `responseDestination`.
get fun get_executor(from: address, salt: int): address {
    return Router.load().codes.load().executorOf(from, salt).calculateAddress();
}

/// Tact returned `Escrow?` as a tuple of its fields or null; so does this getter.
get fun get_pending(from: address, ref: int): tuple? {
    val found = Router.load().escrows.get(escrowKey(from, ref) as uint256);
    if (!found.isFound) { // NULL-R11
        return null;
    }
    return found.loadValue().unpack().toTuple();
}

/// 0 none, 1 payment in flight, 2 funded (the call is out), 3 release owed, 4 refund owed (a transfer bounced).
get fun get_escrow_state(key: int): int {
    val found = Router.load().escrows.get(key as uint256);
    return found.isFound ? found.loadValue().load().stage + 1 : 0; // NULL-R12
}

/// The least TON for this RelayCall `body` (priced from its sizes and the current config).
get fun get_relay_value(body: cell): int {
    val msg = RelayCall.fromCell(body);
    val t = msg.tail.load();
    return Router.load().codes.load().relayBudget(msg, t, parseMetaOp(t.payOp).extra).value;
}

/// The least TON for a RelayRefund that settles a funded escrow.
get fun get_refund_value(): int {
    return Router.load().codes.load().settleValue();
}

/// The least TON an executor starts `call` with at `callMin` (below it, it reports a failure: refund).
get fun get_exec_start(call: cell, callMin: int): int {
    return execStart(call, callMin, Router.load().codes.load().execKeep());
}

get fun get_call_floor(): int {
    return callFloor();
}

get fun get_exec_keep(): int {
    return Router.load().codes.load().execKeep();
}

get fun get_codes(): CodeSet {
    val c = Router.load().codes.load();
    return { wallet: c.wallet.hash, mandate: c.mandateHash };
}

get fun get_code_set(): FullCodeSet {
    val c = Router.load().codes.load();
    return {
        walletHash: c.wallet.hash, walletDepth: c.wallet.depth, walletCells: c.walletCells, walletBits: c.walletBits,
        mandateHash: c.mandateHash, executorHash: c.executorCode.hash(),
    };
}
