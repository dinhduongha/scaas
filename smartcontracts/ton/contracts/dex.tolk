// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Escrow DEX (R35 on TON, R10-7). No atomicity across contracts on TON, so each signed order leg is a
// jetton transfer into escrow here; a match pays both legs out; unmatched legs are refundable by anyone
// after expiry (review S8); a signed `revoke` cancels. Fill-or-kill: an order fills completely or not at all.
// Every leg and cancel arrives as a TEP-74 notification from one of the DEX's own jetton wallets.
// Ported 1:1 from legacy/tact/contracts/dex.tact. The matching check returns what the settlement uses (`MatchPlan`),
// so the settlement looks nothing up again.
tolk 1.5

import "common"

const PAYOUT_TON = 50000000 // 0.05
const MATCH_GAS = 30000000 // 0.03
const MAX_FEE_PPM = 10000 // 1 %

struct Market {
    enabled: bool
    makerPpm: uint32
    takerPpm: uint32
}

struct Order {
    owner: address
    tokenIn: address
    amountIn: coins
    validUntil: uint64
    seq: uint64
    params: cell // the signed TradeParams cell
}

struct (0x5b0a1d20) SetMarket {
    a: address
    b: address
    enabled: bool
    makerPpm: uint32
    takerPpm: uint32
}

struct (0x5b0a1d21) Match {
    a: uint256
    b: uint256
}

struct (0x5b0a1d22) Refund {
    orderHash: uint256
}

struct (0x5b0a1d23) WithdrawFees {
    master: address
    to: address
    amount: coins
}

struct Dex {
    admin: address
    seq: uint64
    wallet: WalletCodeRef
    markets: map<uint256, Market>
    wallets: map<address, address> // our jetton wallet -> its master: O(1) whatever the number of markets
    orders: map<uint256, Cell<Order>>
    fees: map<address, coins> // fees, plus payouts that bounced (admin-held, returned from the bounce trail)
}

fun Dex.load() {
    return Dex.fromCell(contract.getData());
}

fun Dex.save(self) {
    contract.setData(self.toCell());
}

fun pairKey(x: address, y: address): int {
    val (wx, hx) = x.getWorkchainAndHash();
    val (wy, hy) = y.getWorkchainAndHash();
    if (hx < hy) {
        return beginCell().storeAddress(x).storeAddress(y).endCell().hash();
    }
    return beginCell().storeAddress(y).storeAddress(x).endCell().hash();
}

/// A parsed leg: `order` is null when the leg is not a valid order for this DEX (it is refunded).
struct Leg {
    digest: int
    order: Order?
}

/// What a match settles: both orders and their fees (-1 never: a plan exists only when both fees are allowed).
struct MatchPlan {
    a: Order
    b: Order
    feeA: int
    feeB: int
}

type DexMessage = SetMarket | JettonNotification | Match | Refund | WithdrawFees

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return; // deploy / TON top-up
    }
    val msg = DexMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var d = Dex.load();
    match (msg) {
        SetMarket => {
            assert (in.senderAddress == d.admin) throw E_SENDER;
            assert (msg.makerPpm <= MAX_FEE_PPM && msg.takerPpm <= MAX_FEE_PPM) throw E_PARAMS;
            d.markets.set(pairKey(msg.a, msg.b) as uint256, { enabled: msg.enabled, makerPpm: msg.makerPpm, takerPpm: msg.takerPpm });
            d.wallets.set(d.wallet.addressOf(contract.getAddress(), msg.a), msg.a);
            d.wallets.set(d.wallet.addressOf(contract.getAddress(), msg.b), msg.b);
            d.save();
            createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: in.senderAddress })
                .send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE | SEND_MODE_IGNORE_ERRORS); // Tact `cashback`
        }
        // A leg arrives through the DEX's own jetton wallet. Never throw here: the tokens are already ours —
        // anything wrong is refunded instead.
        JettonNotification => {
            val ours = d.wallets.get(in.senderAddress);
            if (!ours.isFound) { // NULL-D1: not one of our wallets: nothing was credited to us
                return;
            }
            val master = ours.loadValue();
            var body = forwardBody(msg.forwardPayload);
            if (body.remainingBitsCount() == 32 + 256 && body.remainingRefsCount() == 0 && body.preloadUint(32) == CANCEL_TAG) {
                body.skipBits(32);
                d.cancel(in.valueCoins, master, msg.sender, body.loadUint(256));
                d.save();
                return;
            }
            val leg = d.parseLeg(master, msg);
            val order = leg.order;
            if (order == null || d.orders.exists(leg.digest as uint256)) { // NULL-D2: a bad or duplicate leg is refunded
                d.refundLeg(master, msg.sender, msg.amount);
                return;
            }
            d.orders.set(leg.digest as uint256, order.toCell());
            d.seq += 1;
            var hint = forwardBody(msg.forwardPayload);
            hint.skipBits(32);
            val matchWith = hint.loadUint(256);
            if (matchWith != 0 && in.valueCoins >= PAYOUT_TON * 2 + MATCH_GAS) {
                val plan = d.matchPlan(matchWith, leg.digest);
                if (plan != null) { // no plan (NULL-D9..D12 among the reasons): the leg rests
                    d.settle(matchWith, leg.digest, plan);
                }
            }
            d.save();
        }
        Match => {
            assert (in.valueCoins >= PAYOUT_TON * 2 + MATCH_GAS) throw E_VALUE;
            val plan = d.matchPlan(msg.a, msg.b);
            assert (plan != null) throw 731;
            reserveBalance(in.valueCoins);
            d.settle(msg.a, msg.b, plan);
            d.save();
            returnExcess(in.senderAddress);
        }
        Refund => {
            assert (in.valueCoins >= PAYOUT_TON + MATCH_GAS) throw E_VALUE;
            val c = d.orders.get(msg.orderHash);
            assert (c.isFound) throw 732; // NULL-D5
            val o = c.loadValue().load();
            assert (blockchain.now() >= o.validUntil) throw 733;
            d.orders.delete(msg.orderHash);
            reserveBalance(in.valueCoins);
            d.payout(o.tokenIn, o.owner, o.amountIn, PAYOUT_TON);
            d.save();
            returnExcess(in.senderAddress);
        }
        WithdrawFees => {
            assert (in.senderAddress == d.admin) throw E_SENDER;
            val f = d.fees.get(msg.master);
            assert (f.isFound) throw E_BALANCE; // NULL-D6 (Tact: one `throwUnless(E_BALANCE, f != null && …)`)
            val held = f.loadValue();
            assert (held >= msg.amount && msg.amount > 0) throw E_BALANCE;
            d.fees.set(msg.master, held - msg.amount);
            d.payout(msg.master, msg.to, msg.amount, PAYOUT_TON);
            d.save();
        }
    }
}

/// A payout or refund the DEX's own wallet refused: keep the tokens on record instead of losing them
/// (review L14). Only our wallets' bounces count. 256-bit bounce: op, queryId, amount.
fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    if (b.loadUint(32) != 0x0f8a7ea5) {
        return;
    }
    b.skipBits(64);
    val amount = b.loadCoins();
    var d = Dex.load();
    val ours = d.wallets.get(in.senderAddress);
    if (ours.isFound) { // NULL-D4: a bounce from anyone else is ignored
        d.addFee(ours.loadValue(), amount);
        d.save();
    }
}

/// The owner's signed `revoke`, sent as a zero-amount transfer of the order's token after its leg: on the same
/// path (owner wallet -> our wallet -> us) TON delivers it after the leg, so an unknown order is one that is
/// gone (matched, refunded) or never came — nothing to remember (review L11). The wallet sends it with at
/// least CANCEL_TON, which pays the payout.
fun Dex.cancel(mutate self, value: int, master: address, owner: address, orderHash: int) {
    val c = self.orders.get(orderHash as uint256);
    if (!c.isFound) { // NULL-D3
        return;
    }
    val o = c.loadValue().load();
    if (o.owner != owner || o.tokenIn != master || value < PAYOUT_TON + MATCH_GAS) {
        return;
    }
    self.orders.delete(orderHash as uint256);
    self.payout(o.tokenIn, o.owner, o.amountIn, PAYOUT_TON);
}

fun Dex.parseLeg(self, master: address, n: JettonNotification): Leg {
    val fail: Leg = { digest: 0, order: null };
    val body = forwardBody(n.forwardPayload);
    if (body.remainingBitsCount() != 32 + 256 || body.remainingRefsCount() != 2 || body.preloadUint(32) != TRADE_TAG) {
        return fail;
    }
    val opCell = body.preloadRef();
    var b2 = body;
    b2.loadRef();
    val paramsCell = b2.preloadRef();
    try {
        val m = parseMetaOp(opCell);
        val p = parseTradeParams(paramsCell);
        if (m.op != OP_TRADE || m.network != globalId() || m.from != n.sender || m.to != contract.getAddress() ||
            m.amount != n.amount || m.extra != paramsCell.hash() || m.validUntil <= blockchain.now() ||
            p.tokenIn != master || p.maxFeePpm > MAX_FEE_PPM) {
            return fail;
        }
        val mk = self.markets.get(pairKey(p.tokenIn, p.tokenOut) as uint256);
        if (!mk.isFound) { // NULL-D7: no market for the pair
            return fail;
        }
        if (!mk.loadValue().enabled) {
            return fail;
        }
        return {
            digest: m.digest,
            order: { owner: m.from, tokenIn: master, amountIn: n.amount, validUntil: m.validUntil, seq: self.seq, params: paramsCell },
        };
    } catch (e) {
        return fail;
    }
}

/// Fee (in the token received) charged to `o` when trading against `other` in market `mk`; -1 = not allowed.
fun feeFor(o: Order, other: Order, p: TradeParams, mk: Market, received: int): int {
    val ppm = o.seq < other.seq ? mk.makerPpm : mk.takerPpm;
    if (ppm > p.maxFeePpm) {
        return -1;
    }
    return received * ppm / 1000000;
}

/// Tact `canMatch`: null when the two orders cannot match, else what `settle` pays.
fun Dex.matchPlan(self, ha: int, hb: int): MatchPlan? {
    if (ha == hb) {
        return null;
    }
    val ca = self.orders.get(ha as uint256);
    val cb = self.orders.get(hb as uint256);
    if (!ca.isFound || !cb.isFound) { // NULL-D9
        return null;
    }
    val a = ca.loadValue().load();
    val b = cb.loadValue().load();
    val pa = parseTradeParams(a.params);
    val pb = parseTradeParams(b.params);
    if (pa.tokenOut != b.tokenIn || pb.tokenOut != a.tokenIn) {
        return null;
    }
    if (blockchain.now() >= a.validUntil || blockchain.now() >= b.validUntil) {
        return null;
    }
    val found = self.markets.get(pairKey(a.tokenIn, b.tokenIn) as uint256);
    if (!found.isFound) { // NULL-D10
        return null;
    }
    val mk = found.loadValue();
    if (!mk.enabled) {
        return null;
    }
    val cpa = pa.counterparty;
    if (cpa != null && cpa != b.owner) { // NULL-D11
        return null;
    }
    val cpb = pb.counterparty;
    if (cpb != null && cpb != a.owner) { // NULL-D12
        return null;
    }
    // pa.tokenOut == b.tokenIn and pb.tokenOut == a.tokenIn: Tact's feeFor looked up this same market again
    val feeA = feeFor(a, b, pa, mk, b.amountIn);
    val feeB = feeFor(b, a, pb, mk, a.amountIn);
    if (feeA < 0 || feeB < 0) {
        return null;
    }
    if (b.amountIn - feeA < pa.minOut || a.amountIn - feeB < pb.minOut) {
        return null;
    }
    return { a, b, feeA, feeB };
}

fun Dex.settle(mutate self, ha: int, hb: int, p: MatchPlan) {
    self.orders.delete(ha as uint256);
    self.orders.delete(hb as uint256);
    self.addFee(p.b.tokenIn, p.feeA);
    self.addFee(p.a.tokenIn, p.feeB);
    emitLog(TradeSettled { a: ha, b: hb });
    self.payout(p.b.tokenIn, p.a.owner, p.b.amountIn - p.feeA, PAYOUT_TON);
    self.payout(p.a.tokenIn, p.b.owner, p.a.amountIn - p.feeB, PAYOUT_TON);
}

fun Dex.addFee(mutate self, master: address, amount: int) {
    if (amount > 0) {
        val f = self.fees.get(master);
        self.fees.set(master, (f.isFound ? f.loadValue() as int : 0) + amount); // NULL-D15
    }
}

/// Keep the DEX's own balance; payouts then spend the caller's TON and `returnExcess` hands back the rest
/// (R10-11: unspent gas goes back to the caller, not into the DEX).
fun reserveBalance(value: int) {
    reserveToncoinsOnBalance(max(contract.getOriginalBalance() - value, MIN_STORAGE), RESERVE_MODE_AT_MOST);
}

fun returnExcess(to: address) {
    sendExcesses(to, 0, SEND_MODE_CARRY_ALL_BALANCE | SEND_MODE_IGNORE_ERRORS);
}

/// A bad or duplicate leg goes back on the TON it came with, never on the DEX's balance (review agy #2):
/// The payer wallet sends a leg with at least MIN_LEG_TON; a refund that still fails bounces into `fees`.
fun Dex.refundLeg(self, master: address, to: address, amount: int) {
    if (amount <= 0) {
        return;
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: 0,
        dest: self.wallet.addressOf(contract.getAddress(), master),
        body: JettonTransfer {
            queryId: 0,
            amount,
            destination: to,
            responseDestination: to,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: emptyForwardPayload(),
        },
    }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
}

/// Jetton transfer out of the DEX's wallet for `master`; TON for gas comes from the DEX balance, which
/// the incoming message topped up (each entry point checks its value).
fun Dex.payout(self, master: address, to: address, amount: int, ton: int) {
    if (amount <= 0) {
        return;
    }
    createMessage({
        bounce: BounceMode.Only256BitsOfBody,
        value: ton,
        dest: self.wallet.addressOf(contract.getAddress(), master),
        body: JettonTransfer {
            queryId: 0,
            amount,
            destination: to,
            responseDestination: null,
            customPayload: null,
            forwardTonAmount: 0,
            forwardPayload: emptyForwardPayload(),
        },
    }).send(SEND_MODE_REGULAR);
}

/// Tact returned `Order?` as a tuple of its fields or null; so does this getter.
get fun get_order(h: int): tuple? {
    val c = Dex.load().orders.get(h as uint256);
    if (!c.isFound) { // NULL-D16
        return null;
    }
    return c.loadValue().load().toTuple();
}

/// The wallet code fixed at deploy, hash and depth (review T-4).
get fun get_code_set(): WalletCodeRef {
    return Dex.load().wallet;
}

get fun get_fees(master: address): int {
    val f = Dex.load().fees.get(master);
    return f.isFound ? f.loadValue() as int : 0; // NULL-D17
}
