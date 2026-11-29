// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// SCaaS jetton wallet (TEP-74) with contract-level meta-transactions (R67, R30). Ported 1:1 from
// legacy/tact/contracts/jetton.tact (`ScaasJettonWallet`). Sibling wallets run this same code (`contract.getCode()`).
tolk 1.5

import "common"

// Per-contract lane -> next nonce (R30, R9), in two generations rotated every LANE_TTL (review M4): an entry
// written at t is kept until >= t + LANE_TTL, and no MetaOp executed at t is valid past t + LANE_TTL, so a
// dropped entry can never be replayed. A lane unused for two windows starts again at nonce 0.
struct Wallet {
    owner: address
    master: address
    balance: coins
    pubkey: uint256 // owner's Ed25519 key; 0 = not bound yet (R10-5)
    passkey: cell? // PasskeyRecord (R10-6)
    lanes: map<uint256, uint64>
    oldLanes: map<uint256, uint64>
    rotatedAt: uint32
    laneCount: uint32
    oldCount: uint32
}

// Storage layout (Tact's, kept by the port): `owner master balance pubkey passkey ^[lanes oldLanes rotatedAt laneCount oldCount]`.
struct WalletTail {
    lanes: map<uint256, uint64>
    oldLanes: map<uint256, uint64>
    rotatedAt: uint32
    laneCount: uint32
    oldCount: uint32
}

struct WalletStorage {
    owner: address
    master: address
    balance: coins
    pubkey: uint256
    passkey: cell?
    tail: Cell<WalletTail>
}

fun Wallet.load(): Wallet {
    val s = WalletStorage.fromCell(contract.getData());
    val t = s.tail.load();
    return {
        owner: s.owner, master: s.master, balance: s.balance, pubkey: s.pubkey, passkey: s.passkey,
        lanes: t.lanes, oldLanes: t.oldLanes, rotatedAt: t.rotatedAt, laneCount: t.laneCount, oldCount: t.oldCount,
    };
}

fun Wallet.save(self) {
    val t: WalletTail = {
        lanes: self.lanes, oldLanes: self.oldLanes, rotatedAt: self.rotatedAt, laneCount: self.laneCount, oldCount: self.oldCount,
    };
    val s: WalletStorage = {
        owner: self.owner, master: self.master, balance: self.balance, pubkey: self.pubkey, passkey: self.passkey,
        tail: t.toCell(),
    };
    contract.setData(s.toCell());
}

/// StateInit of `owner`'s wallet for our master: our own code, a new wallet's data.
fun Wallet.walletOf(self, owner: address): AutoDeployAddress {
    return { stateInit: { code: contract.getCode(), data: walletData(owner, self.master) } };
}

struct JettonWalletData {
    balance: int
    owner: address
    master: address
    code: cell
}

type WalletMessage = JettonTransfer | JettonTransferInternal | JettonBurn | SignedOp

fun onInternalMessage(in: InMessage) {
    val msg = WalletMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var w = Wallet.load();
    match (msg) {
        // ---------------------------------------------------------------- TEP-74
        JettonTransfer => {
            assert (in.senderAddress == w.owner) throw E_SENDER;
            assert (in.valueCoins > msg.forwardTonAmount + MIN_TRANSFER_TON) throw E_VALUE;
            w.sendOut(msg.destination, msg.amount, msg.queryId, msg.responseDestination, msg.forwardTonAmount,
                      msg.forwardPayload, SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
            w.save();
        }
        JettonTransferInternal => {
            if (in.senderAddress != w.master) {
                assert (in.senderAddress == w.walletOf(msg.sender).calculateAddress()) throw E_SENDER;
            }
            w.balance += msg.amount;
            w.save();
            reserveToncoinsOnBalance(max(contract.getOriginalBalance() - in.valueCoins, w.storageReserve()), RESERVE_MODE_AT_MOST);
            var body = forwardBody(msg.forwardPayload);
            if (body.remainingBitsCount() == 288 && body.remainingRefsCount() == 0 && body.preloadUint(32) == PAY_TAG) {
                body.skipBits(32);
                emitLog(PaymentSettled { from: msg.sender, to: w.owner, amount: msg.amount, payRef: body.loadUint(256) });
            }
            if (msg.forwardTonAmount > 0) {
                createMessage({
                    bounce: BounceMode.NoBounce,
                    value: msg.forwardTonAmount,
                    dest: w.owner,
                    body: JettonNotification {
                        queryId: msg.queryId,
                        amount: msg.amount,
                        sender: msg.sender,
                        forwardPayload: msg.forwardPayload,
                    },
                }).send(SEND_MODE_PAY_FEES_SEPARATELY);
            }
            val response = msg.responseDestination;
            if (response != null) { // NULL-J2: no response address, no excess
                sendExcesses(response, msg.queryId, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
            }
        }
        JettonBurn => {
            assert (in.senderAddress == w.owner) throw E_SENDER;
            assert (msg.amount > 0 && w.balance >= msg.amount) throw E_BALANCE;
            w.balance -= msg.amount;
            w.save();
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: w.master,
                body: JettonBurnNotification {
                    queryId: msg.queryId,
                    amount: msg.amount,
                    sender: w.owner,
                    responseDestination: msg.responseDestination,
                },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        // ---------------------------------------------------------------- meta-tx (R30)
        SignedOp => {
            w.signedOp(in.senderAddress, in.valueCoins, msg);
            w.save();
        }
    }
}

/// A transfer or a burn our sibling or the master refused: the amount comes back (256-bit bounce: op, queryId, amount).
fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    val op = b.loadUint(32);
    if (op != 0x178d4519 && op != 0x7bdd97de) {
        return;
    }
    b.skipBits(64);
    var w = Wallet.load();
    w.balance += b.loadCoins();
    w.save();
}

fun Wallet.signedOp(mutate self, sender: address, value: int, msg: SignedOp) {
    val t = msg.tail.load();
    assert (value >= MIN_SIGNED_OP_TON + t.forwardTon) throw E_VALUE;
    val m = parseMetaOp(msg.op);
    checkMetaOpEnvelope(m, sender);
    assert (m.validUntil <= blockchain.now() + LANE_TTL) throw E_TTL;
    assert (m.from == self.owner) throw E_FROM;
    if (self.pubkey == 0) {
        val si = t.stateInit;
        assert (si != null) throw E_NO_KEY; // NULL-J3
        self.pubkey = pubkeyFromStateInit(self.owner, si);
    }
    var a = msg.auth.beginParse();
    val kind = a.loadUint(8);
    if (kind == AUTH_TONCONNECT) {
        checkTonConnect(a, self.owner, msg.op, self.pubkey);
    } else if (kind == AUTH_PASSKEY) {
        val passkey = self.passkey;
        assert (passkey != null) throw E_NO_KEY; // NULL-J4
        assert (m.op != OP_SET_KEY) throw E_AUTH; // a passkey cannot rotate keys on its own
        checkPasskey(a, passkey, m.digest);
    } else {
        throw E_AUTH;
    }

    self.rotateLanes();
    val next = self.laneNext(m.lane);
    // A revoke may name an order that already left this wallet (its nonce is spent): it takes the next nonce.
    // Both forms leave the lane at nonce + 2 (NET-TON-18): the first form also spends the second form's slot, so a
    // resend of the same signed revoke is refused (E_NONCE) and never sends a cancel (review L11; T16 fix 2).
    assert (next == m.nonce || (m.op == OP_REVOKE && next == m.nonce + 1)) throw E_NONCE;
    self.setLane(m.lane, m.op == OP_REVOKE ? m.nonce + 2 : next + 1);

    reserveToncoinsOnBalance(max(contract.getOriginalBalance() - value, self.storageReserve()), RESERVE_MODE_AT_MOST);
    emitLog(MetaTransactionExecuted { master: self.master, from: self.owner, digest: m.digest });
    if (m.op == OP_PAY) {
        assert (t.forwardTon >= m.extra) throw E_VALUE;
        assert (m.amount > 0) throw E_BALANCE;
        val params = t.params;
        if (params != null) { // NULL-J5: no params = a plain pay
            // CTR-MTX-26 pay-meta: `params = salt:uint256 ^meta`; the signed payRef commits to (salt, meta), and
            // lane payLane(payRef) at nonce 0 pays a (payer, payId) at most once (this wallet is the payer's).
            var p = params.beginParse();
            val salt = p.loadUint(256);
            val meta = p.loadRef();
            p.assertEnd();
            assert (m.payRef == metaPayId(salt, meta) && m.lane == payLane(m.payRef) && m.nonce == 0) throw E_PARAMS;
            requireSnake(meta);
            emitLog(PaymentMeta { master: self.master, payId: m.payRef, meta });
        }
        self.sendOut(m.to, m.amount, 0, t.responseDestination, t.forwardTon, payTag(m.payRef), SEND_MODE_CARRY_ALL_BALANCE);
    } else if (m.op == OP_TRADE) {
        val params = t.params;
        assert (params != null) throw E_PARAMS; // NULL-J6 (Tact: one `throwUnless(E_PARAMS, params != null && …)`)
        assert (params.hash() == m.extra) throw E_PARAMS;
        assert (t.forwardTon >= max(parseTradeParams(params).forwardTon, MIN_LEG_TON)) throw E_VALUE;
        assert (m.amount > 0) throw E_BALANCE;
        val leg = beginCell()
            .storeUint(TRADE_TAG, 32)
            .storeRef(msg.op)
            .storeRef(params)
            .storeUint(t.matchWith, 256)
            .endCell();
        self.sendOut(m.to, m.amount, 0, t.responseDestination, t.forwardTon,
                     beginCell().storeBool(true).storeRef(leg).toSlice(), SEND_MODE_CARRY_ALL_BALANCE);
    } else if (m.op == OP_REVOKE) {
        relayAck(sender, m.digest);
        if (next == m.nonce) {
            // The order never left this wallet and now never will: spending its nonce is the whole cancel.
            excessTo(t.responseDestination);
        } else {
            assert (t.forwardTon >= CANCEL_TON) throw E_VALUE;
            self.sendOut(m.to, 0, 0, t.responseDestination, t.forwardTon,
                         beginCell().storeBool(true).storeRef(beginCell().storeUint(CANCEL_TAG, 32).storeUint(m.extra, 256).endCell()).toSlice(),
                         SEND_MODE_CARRY_ALL_BALANCE);
        }
    } else if (m.op == OP_SET_KEY) {
        if (m.extra == 0) {
            self.passkey = null;
        } else {
            val params = t.params;
            assert (params != null) throw E_PARAMS; // NULL-J7
            assert (params.hash() == m.extra) throw E_PARAMS;
            var rec = params.beginParse();
            rec.skipBits(264 + 256);
            rec.loadRef();
            rec.assertEnd();
            self.passkey = params;
        }
        relayAck(sender, m.digest);
        excessTo(t.responseDestination);
    } else {
        throw E_OP;
    }
}

fun Wallet.storageReserve(self): int {
    return MIN_STORAGE + (self.laneCount + self.oldCount) * LANE_RESERVE;
}

fun excessTo(to: address) {
    sendExcesses(to, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
}

fun Wallet.rotateLanes(mutate self) {
    val now = blockchain.now();
    if (now < self.rotatedAt + LANE_TTL) {
        return;
    }
    if (now < self.rotatedAt + 2 * LANE_TTL) {
        self.oldLanes = self.lanes;
        self.oldCount = self.laneCount;
    } else {
        self.oldLanes = createEmptyMap(); // the current generation was written before rotatedAt + LANE_TTL
        self.oldCount = 0;
    }
    self.lanes = createEmptyMap();
    self.laneCount = 0;
    self.rotatedAt = now;
}

/// Next nonce of `lane` as the rotation at `now()` would leave it (the getter answers without rotating).
fun Wallet.laneNext(self, lane: int): int {
    val now = blockchain.now();
    if (now >= self.rotatedAt + 2 * LANE_TTL) {
        return 0;
    }
    val n = self.lanes.get(lane as uint256);
    if (n.isFound) { // NULL-J8
        return n.loadValue();
    }
    if (now >= self.rotatedAt + LANE_TTL) {
        return 0;
    }
    val o = self.oldLanes.get(lane as uint256);
    return o.isFound ? o.loadValue() as int : 0; // NULL-J9
}

fun Wallet.setLane(mutate self, lane: int, next: int) {
    if (!self.lanes.exists(lane as uint256)) {
        self.laneCount += 1;
        if (self.oldLanes.exists(lane as uint256)) {
            self.oldLanes.delete(lane as uint256);
            self.oldCount -= 1;
        }
    }
    self.lanes.set(lane as uint256, next as uint64);
}

fun Wallet.sendOut(mutate self, to: address, amount: int, queryId: int, response: address?, forwardTon: int,
                   payload: slice, mode: int) {
    assert (amount >= 0 && self.balance >= amount) throw E_BALANCE;
    self.balance -= amount;
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: 0,
        dest: self.walletOf(to),
        body: JettonTransferInternal {
            queryId,
            amount,
            sender: self.owner,
            responseDestination: response,
            forwardTonAmount: forwardTon,
            forwardPayload: payload,
        },
    }).send(mode);
}

// ---------------------------------------------------------------- getters

get fun get_wallet_data(): JettonWalletData {
    val w = Wallet.load();
    return { balance: w.balance, owner: w.owner, master: w.master, code: contract.getCode() };
}

get fun get_lane_nonce(lane: int): int {
    return Wallet.load().laneNext(lane);
}

get fun get_owner_pubkey(): int {
    return Wallet.load().pubkey;
}

get fun get_passkey(): cell? {
    return Wallet.load().passkey;
}

get fun get_meta_pay_id(salt: int, meta: cell): int {
    return metaPayId(salt, meta);
}

get fun get_pay_lane(p: int): int {
    return payLane(p);
}
