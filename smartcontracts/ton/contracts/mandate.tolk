// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Mandate (R25 on TON): funds sit in the Mandate's own jetton wallet; a delegate key (ed25519)
// signs payments within per-payment / per-period caps to listed payees until expiry; each payRef pays once.
// The owner revokes or withdraws with TON Connect-signed ops on the Mandate's own lanes.
// Ported 1:1 from legacy/tact/contracts/mandate.tact. Its own wallet is derived from the wallet code's hash and
// depth, fixed at deploy (controller call D1).
tolk 1.5

import "common"

// A transfer to our own wallet bounces in the next transaction; 64 in-flight payouts is far more than can be
// pending at once. ponytail: ring of 64, a bounce older than that restores nothing (the owner can still withdraw).
const INFLIGHT_RING = 64

struct (0x5b0a1d10) MandatePay {
    op: cell
    signature: bits512
    responseDestination: address
}

struct MandateTerms {
    perPayment: coins
    perPeriod: coins
    periodSeconds: uint32
    expiresAt: uint64
}

/// What a payout took, to undo it if our wallet bounces the transfer (review L9).
struct Inflight {
    payRef: uint256 // delegate pays only (0 for the owner's withdrawals)
    debited: coins
    spent: coins
    periodStart: uint64
}

struct MandateState {
    revoked: bool
    periodStart: uint64
    spent: coins
    balance: coins
    terms: MandateTerms
    ownerPubkey: uint256
    delegatePubkey: uint256
}

struct Mandate {
    owner: address
    master: address
    wallet: WalletCodeRef
    st: MandateState
    payees: map<address, bool>
    usedRefs: map<uint256, bool>
    lanes: map<uint256, uint64>
    payouts: uint64
    inflight: map<uint64, Inflight>
}

// Storage: `owner master walletCodeHash walletCodeDepth payouts ^core ^keys ^maps` (the owner first: the node reads
// it from a relayed revoke's target data).
struct MandateCore {
    revoked: bool
    periodStart: uint64
    spent: coins
    balance: coins
    terms: MandateTerms
}

struct MandateKeys {
    ownerPubkey: uint256
    delegatePubkey: uint256
}

struct MandateMaps {
    payees: map<address, bool>
    usedRefs: map<uint256, bool>
    lanes: map<uint256, uint64>
    inflight: map<uint64, Inflight>
}

struct MandateStorage {
    owner: address
    master: address
    wallet: WalletCodeRef
    payouts: uint64
    core: Cell<MandateCore>
    keys: Cell<MandateKeys>
    maps: Cell<MandateMaps>
}

fun Mandate.load(): Mandate {
    val s = MandateStorage.fromCell(contract.getData());
    val c = s.core.load();
    val k = s.keys.load();
    val m = s.maps.load();
    return {
        owner: s.owner,
        master: s.master,
        wallet: s.wallet,
        st: {
            revoked: c.revoked, periodStart: c.periodStart, spent: c.spent, balance: c.balance, terms: c.terms,
            ownerPubkey: k.ownerPubkey, delegatePubkey: k.delegatePubkey,
        },
        payees: m.payees,
        usedRefs: m.usedRefs,
        lanes: m.lanes,
        payouts: s.payouts,
        inflight: m.inflight,
    };
}

fun Mandate.save(self) {
    val c: MandateCore = {
        revoked: self.st.revoked, periodStart: self.st.periodStart, spent: self.st.spent, balance: self.st.balance,
        terms: self.st.terms,
    };
    val k: MandateKeys = { ownerPubkey: self.st.ownerPubkey, delegatePubkey: self.st.delegatePubkey };
    val m: MandateMaps = { payees: self.payees, usedRefs: self.usedRefs, lanes: self.lanes, inflight: self.inflight };
    val s: MandateStorage = {
        owner: self.owner, master: self.master, wallet: self.wallet, payouts: self.payouts,
        core: c.toCell(), keys: k.toCell(), maps: m.toCell(),
    };
    contract.setData(s.toCell());
}

fun Mandate.myWallet(self): address {
    return self.wallet.addressOf(contract.getAddress(), self.master);
}

type MandateMessage = JettonNotification | MandatePay | SignedOp

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return; // deploy / TON top-up
    }
    val msg = MandateMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var md = Mandate.load();
    match (msg) {
        JettonNotification => {
            // Only deposits that arrive through the Mandate's own wallet of its token count.
            if (in.senderAddress == md.myWallet()) {
                md.st.balance += msg.amount;
                md.save();
            }
        }
        MandatePay => {
            assert (in.valueCoins >= MANDATE_GAS * 2) throw E_VALUE;
            val m = parseMetaOp(msg.op);
            checkMetaOpEnvelope(m, in.senderAddress);
            assert (m.op == OP_MANDATE_PAY) throw E_OP;
            assert (m.from == contract.getAddress()) throw E_FROM;
            assert (isSignatureValid(m.digest, msg.signature as slice, md.st.delegatePubkey)) throw E_SIG;
            assert (!md.st.revoked) throw 721;
            assert (blockchain.now() < md.st.terms.expiresAt) throw 722;
            val listed = md.payees.get(m.to);
            assert (listed.isFound && listed.loadValue()) throw 723;
            assert (m.amount > 0 && m.amount <= md.st.terms.perPayment) throw 724;
            if (blockchain.now() >= md.st.periodStart + md.st.terms.periodSeconds) {
                md.st.periodStart = blockchain.now();
                md.st.spent = 0;
            }
            assert (md.st.spent + m.amount <= md.st.terms.perPeriod) throw 725;
            assert (md.st.balance >= m.amount) throw E_BALANCE;
            assert (!md.usedRefs.exists(m.payRef as uint256)) throw 726;
            md.usedRefs.set(m.payRef as uint256, true);
            md.st.spent += m.amount;
            md.payOut(in.valueCoins, m, msg.responseDestination,
                      { payRef: m.payRef, debited: m.amount, spent: m.amount, periodStart: md.st.periodStart });
            md.save();
        }
        // Owner ops: `revoke` (stops the delegate) and `pay` (withdraw to `to`), signed like any MetaOp.
        SignedOp => {
            assert (in.valueCoins >= MANDATE_GAS * 2) throw E_VALUE;
            val t = msg.tail.load();
            val m = parseMetaOp(msg.op);
            checkMetaOpEnvelope(m, in.senderAddress);
            assert (m.from == md.owner) throw E_FROM;
            var a = msg.auth.beginParse();
            assert (a.loadUint(8) == AUTH_TONCONNECT) throw E_AUTH;
            checkTonConnect(a, md.owner, msg.op, md.st.ownerPubkey);
            assert (md.laneNext(m.lane) == m.nonce) throw E_NONCE;
            md.lanes.set(m.lane as uint256, (m.nonce + 1) as uint64);
            if (m.op == OP_REVOKE) {
                md.st.revoked = true;
                md.save();
                reserveToncoinsOnBalance(max(contract.getOriginalBalance() - in.valueCoins, MIN_STORAGE), RESERVE_MODE_AT_MOST);
                emitLog(MetaTransactionExecuted { master: md.master, from: md.owner, digest: m.digest });
                relayAck(in.senderAddress, m.digest);
                sendExcesses(t.responseDestination, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
                return;
            }
            assert (m.op == OP_PAY) throw E_OP;
            // Not capped by the tracked balance: our wallet holds the real one and refuses more. So tokens that reached
            // the wallet without a notification (a deposit with no forward TON, a payee's bounce) stay withdrawable.
            assert (m.amount > 0) throw E_BALANCE;
            val debited = min(m.amount, md.st.balance);
            md.payOut(in.valueCoins, m, t.responseDestination,
                      { payRef: 0, debited, spent: 0, periodStart: md.st.periodStart });
            md.save();
        }
    }
}

/// Our wallet refused a payout: undo what it took — balance, period spend, and the payRef so the same signed
/// payment can run again (review L9). 256-bit bounce: op, then the transfer's queryId.
fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    if (b.loadUint(32) != 0x0f8a7ea5) {
        return;
    }
    val queryId = b.loadUint(64);
    var md = Mandate.load();
    val found = md.inflight.get(queryId as uint64);
    if (!found.isFound) { // NULL-MD2: a payout older than the ring (or none) restores nothing
        return;
    }
    val p = found.loadValue();
    md.inflight.delete(queryId as uint64);
    md.st.balance += p.debited;
    if (p.periodStart == md.st.periodStart) {
        md.st.spent -= min(p.spent, md.st.spent);
    }
    if (p.payRef != 0) {
        md.usedRefs.delete(p.payRef);
    }
    md.save();
}

fun Mandate.payOut(mutate self, value: int, m: MetaOp, response: address, undo: Inflight) {
    self.st.balance -= undo.debited;
    self.payouts += 1;
    self.inflight.set(self.payouts, undo);
    if (self.payouts > INFLIGHT_RING) {
        self.inflight.delete((self.payouts - INFLIGHT_RING) as uint64);
    }
    reserveToncoinsOnBalance(max(contract.getOriginalBalance() - value, MIN_STORAGE), RESERVE_MODE_AT_MOST);
    emitLog(MetaTransactionExecuted { master: self.master, from: m.from, digest: m.digest });
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: 0,
        dest: self.myWallet(),
        body: JettonTransfer {
            queryId: self.payouts,
            amount: m.amount,
            destination: m.to,
            responseDestination: response,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: payTag(m.payRef),
        },
    }).send(SEND_MODE_CARRY_ALL_BALANCE);
}

/// Next nonce of an owner lane (0 = unused; the Mandate's lanes never rotate).
fun Mandate.laneNext(self, lane: int): int {
    val used = self.lanes.get(lane as uint256);
    return used.isFound ? used.loadValue() as int : 0; // NULL-MD1
}

get fun get_state(): MandateState {
    return Mandate.load().st;
}

/// The wallet code fixed at deploy, hash and depth (review T-4).
get fun get_code_set(): WalletCodeRef {
    return Mandate.load().wallet;
}

get fun get_wallet(): address {
    return Mandate.load().myWallet();
}

/// Next nonce of an owner lane (0 = unused): the relayer checks a relayed owner revoke against it before sending
/// (final review F2c).
get fun get_lane_nonce(lane: int): int {
    return Mandate.load().laneNext(lane);
}
