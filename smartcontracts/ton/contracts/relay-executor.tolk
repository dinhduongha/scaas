// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// One-shot relay executor (CTR-MTX-0027, TON): deployed per (router, payer, salt) when the escrow is funded. It holds
// nothing and only its router may start it; the target sees it as the sender, never the router (R18).
// Ported 1:1 from legacy/tact/contracts/relayfee.tact (`RelayExecutor`).
tolk 1.5

import "common"
import "relay-shared"

fun ExecutorStorage.load() {
    return ExecutorStorage.fromCell(contract.getData());
}

fun ExecutorStorage.save(self) {
    contract.setData(self.toCell());
}

fun ExecutorStorage.report(self, ref: int, ok: bool, mode: int) {
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: self.router, body: RelayOutcome { from: self.from, ref, ok } })
        .send(mode);
}

/// After the report the executor holds nothing: late TON goes to the relayer.
fun ExecutorStorage.flush(self) {
    val live = self.live;
    if (live == null) { // NULL-E4: never started, no relayer to flush to
        return;
    }
    val l = live.load();
    if (l.done) {
        sendExcesses(l.parties.load().relayer, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
    }
}

type ExecutorMessage = RelayExec | RelayAck | JettonExcesses

fun onInternalMessage(in: InMessage) {
    val msg = ExecutorMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var st = ExecutorStorage.load();
    match (msg) {
        RelayExec => {
            assert (in.senderAddress == st.router) throw E_SENDER;
            if (st.live != null) {
                // a second escrow on the same (payer, salt): refused, so its payer is refunded
                st.report(msg.ref, false, SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }
            val keep = msg.tail.load().keep;
            var l: ExecLive = {
                ref: msg.ref,
                digest: msg.call.beginParse().preloadRef().hash(), // the MetaOp the served entry acknowledges
                probe: blockchain.logicalTime(),
                acked: false,
                done: false,
                parties: ExecParties { target: msg.target, relayer: msg.relayer }.toCell(),
            };
            if (in.valueCoins < execStart(msg.call, msg.callMin, keep)) {
                l.done = true;
                st.live = l.toCell();
                st.save();
                st.report(msg.ref, false, SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
                return;
            }
            st.live = l.toCell();
            st.save();
            val v = in.valueCoins - fwdOf(msg.call) - probeValue() - fwd1() - keep; // ≥ msg.callMin
            createMessage({ bounce: BounceMode.Only256BitsOfBody, value: v, dest: msg.target, body: msg.call })
                .send(SEND_MODE_PAY_FEES_SEPARATELY);
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: probeValue(),
                dest: msg.target,
                body: RelayProbe { queryId: l.probe },
            }).send(SEND_MODE_PAY_FEES_SEPARATELY);
        }
        // The served entry's acknowledgment: sent in the call's own transaction, so before the probe's bounce.
        RelayAck => {
            val live = st.live;
            if (live != null) { // NULL-E1
                var l = live.load();
                if (!l.done && in.senderAddress == l.parties.load().target && msg.digest == l.digest) {
                    l.acked = true;
                    st.live = l.toCell();
                    st.save();
                }
            }
        }
        // The call's excess TON (its responseDestination is this executor) rides back with the report; one that arrives
        // after the report (a revoke's cancel excess, back along the DEX path) goes on to the relayer.
        JettonExcesses => {
            st.flush();
        }
    }
}

fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    var st = ExecutorStorage.load();
    val live = st.live;
    if (live == null) { // NULL-E2: not started, so no call of ours bounced
        return;
    }
    var l = live.load();
    val target = l.parties.load().target;
    if (b.remainingBitsCount() >= 32 + 64 && b.preloadUint(32) == 0x5b0a1d32) {
        // Every reply of the call's transaction has arrived: released iff it acknowledged.
        b.skipBits(32);
        if (!l.done && in.senderAddress == target && b.loadUint(64) == l.probe) {
            l.done = true;
            st.live = l.toCell();
            st.save();
            st.report(l.ref, l.acked, SEND_MODE_CARRY_ALL_BALANCE);
            return;
        }
        st.flush();
        return;
    }
    // Any other bounce from the target is the call's: it failed.
    if (!l.done && in.senderAddress == target) {
        l.done = true;
        st.live = l.toCell();
        st.save();
        st.report(l.ref, false, SEND_MODE_CARRY_ALL_BALANCE);
        return;
    }
    st.flush();
}
