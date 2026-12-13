"""SCaaS token on Algorand (near-algorand T11; spec §2, §4.1, §4.2, §4.4–§4.6, §4.9).

An app-held ARC-200 ledger in boxes (not an ASA): `"b" ‖ address` → uint256 (native holders), `"u" ‖ UA id` → uint256,
lanes `"l" ‖ sha256(kind ‖ holder ‖ lane)` → uint64 next nonce, allowances `"a" ‖ sha256(owner ‖ spender)` → uint256,
DEX orders sold in this token (T14) `"o" ‖ sha256(kind ‖ holder ‖ lane ‖ nonce)` → uint8 (1 filled, 2 cancelled) and
their order lanes' `"n" ‖ sha256(kind ‖ holder ‖ lane)` → uint64 min_nonce (never the meta-tx lanes); every name 33
bytes, prefixes disjoint; nothing is ever deleted. Each call that creates boxes is preceded in its group
by a payment to the app address of exactly their MBR (§2 row 15: the app's `AcctMinBalance` after minus before; no
payment when nothing is created). No local state (OptIn refused); Update / Delete refused (the ARC-4 router accepts
neither). Supply ≤ 2^128 − 1, so every balance fits the `MetaOp` uint128 amount.

UA balances: the token's own address is the UA pool in ARC-200 terms (`arc200_balanceOf(app) =` the UA total, a move
with a UA side shows as an `arc200_Transfer` to / from it, plus `UaTransfer`), as NEAR's token account.

Signers (T12, spec §4.3): a native payer's 64-byte wallet signature is checked here (its current authority); every other
auth — a UA, or an address signing through its account record — by an inner call to the `account` app fixed at
creation (`verify`, which also opens a UA record lazily and enforces POLICY_PASSKEY_FOR_VALUE). The relayer's MBR
payment then covers this app's new boxes plus the record: the part beyond this app's own boxes is forwarded to the
account app by an inner payment immediately before the inner `verify` (its own exact-MBR check).
"""

import typing

from algopy import Account, BigUInt, Bytes, BoxMap, FixedBytes, Global, GlobalState, Txn, UInt64, arc4, op, subroutine

from common import (
    KIND_ADDRESS,
    KIND_UA,
    OP_CANCEL,
    OP_EXECUTE_TRANSFER,
    OP_INVALIDATE_NONCES,
    OP_PAY,
    OP_TRADE,
    OP_TRANSFER,
    VERIFY,
    VERIFY_KEY,
    Bytes32,
    Holder,
    MetaOp,
    Order,
    account_verify,
    check_envelope,
    digest,
    lane_key,
    mbr_paid,
    mbr_payment,
    meta_pay_id,
    pay_lane,
    rest,
    signed_by,
    verify_native,
    zero,
)

Bytes8 = FixedBytes[typing.Literal[8]]
U128_MAX = 2**128 - 1
BOX_FLAT = 2500  # protocol box MBR: 2,500 + 400 per name + value byte (µALGO)
BOX_BYTE = 400
MBR_AMOUNT_BOX = BOX_FLAT + BOX_BYTE * (33 + 32)  # "b" / "u" / "a" boxes
MBR_LANE_BOX = BOX_FLAT + BOX_BYTE * (33 + 8)  # also a "n" min_nonce box
MBR_ORDER_BOX = BOX_FLAT + BOX_BYTE * (33 + 1)
MIN_NONCE_CAP = 2**63  # CTR-DEX-0010: min_nonce < 2^(w−1), w = 64
FILLED = 1
CANCELLED = 2


class Token(arc4.ARC4Contract):
    def __init__(self) -> None:
        self.name = GlobalState(Bytes32, key="name")
        self.symbol = GlobalState(Bytes8, key="symbol")
        self.decimals = GlobalState(UInt64, key="decimals")
        self.admin = GlobalState(Account, key="admin")
        self.supply = GlobalState(BigUInt, key="supply")
        self.ua_total = GlobalState(BigUInt, key="ua_total")
        self.account_app = GlobalState(UInt64, key="account_app")
        self.balances = BoxMap(Account, arc4.UInt256, key_prefix=b"b")
        self.ua = BoxMap(Bytes32, arc4.UInt256, key_prefix=b"u")
        self.lanes = BoxMap(Bytes32, UInt64, key_prefix=b"l")
        self.allowances = BoxMap(Bytes32, arc4.UInt256, key_prefix=b"a")
        self.orders = BoxMap(Bytes32, arc4.UInt8, key_prefix=b"o")
        self.min_nonces = BoxMap(Bytes32, UInt64, key_prefix=b"n")

    @arc4.abimethod(create="require")
    def create(
        self, name: Bytes32, symbol: Bytes8, decimals: arc4.UInt8, admin: Account, account_app: arc4.UInt64
    ) -> None:
        """`account_app`: the deployment's `account` app (fixed: no method changes it)."""
        self.account_app.value = account_app.as_uint64()
        self.name.value = name
        self.symbol.value = symbol
        self.decimals.value = decimals.as_uint64()
        self.admin.value = admin
        self.supply.value = BigUInt(0)
        self.ua_total.value = BigUInt(0)

    @arc4.baremethod(allow_actions=["NoOp"])
    def budget(self) -> None:
        """Opcode budget for the group (700 per app call, pooled); the relayer adds these as simulate reports."""

    # ------------------------------------------------------------ ARC-200
    @arc4.abimethod(readonly=True)
    def arc200_name(self) -> Bytes32:
        return self.name.value

    @arc4.abimethod(readonly=True)
    def arc200_symbol(self) -> Bytes8:
        return self.symbol.value

    @arc4.abimethod(readonly=True)
    def arc200_decimals(self) -> arc4.UInt8:
        return arc4.UInt8(self.decimals.value)

    @arc4.abimethod(readonly=True)
    def arc200_totalSupply(self) -> arc4.UInt256:
        return arc4.UInt256(self.supply.value)

    @arc4.abimethod(readonly=True)
    def arc200_balanceOf(self, owner: Account) -> arc4.UInt256:
        if owner == Global.current_application_address:
            return arc4.UInt256(self.ua_total.value)
        return self.balances.get(owner, default=arc4.UInt256(0))

    @arc4.abimethod(readonly=True)
    def arc200_allowance(self, owner: Account, spender: Account) -> arc4.UInt256:
        return self.allowances.get(allowance_key(owner, spender), default=arc4.UInt256(0))

    @arc4.abimethod
    def arc200_transfer(self, to: Account, value: arc4.UInt256) -> bool:
        before = Global.current_application_address.min_balance
        self._move(addr_holder(Txn.sender), addr_holder(to), value.as_biguint())
        mbr_paid(before, UInt64(0))
        return True

    @arc4.abimethod
    def arc200_transferFrom(self, owner: Account, to: Account, value: arc4.UInt256) -> bool:
        """CTR-TOK-0001: only an app spends an allowance (the sender is the calling app's own address)."""
        before = Global.current_application_address.min_balance
        assert called_by_app(), "transferFrom: only an app (CTR-TOK-01)"
        key = allowance_key(owner, Txn.sender)
        left = self.allowances.get(key, default=arc4.UInt256(0)).as_biguint()
        assert left >= value.as_biguint(), "allowance exceeded"
        if key in self.allowances:
            self.allowances[key] = arc4.UInt256(left - value.as_biguint())
        self._move(addr_holder(owner), addr_holder(to), value.as_biguint())
        mbr_paid(before, UInt64(0))
        return True

    @arc4.abimethod
    def arc200_approve(self, spender: Account, value: arc4.UInt256) -> bool:
        """CTR-TOK-0001 / README principle 4: an app approves an app. The spender's app id is the call's first foreign
        app (`Txn.applications(1)`), whose address must equal `spender` (an address alone cannot show it is an app's)."""
        before = Global.current_application_address.min_balance
        assert called_by_app(), "approve: only an app (CTR-TOK-01)"
        assert Txn.num_applications >= 1 and Txn.applications(1).address == spender, "approve: spender must be an app"
        self.allowances[allowance_key(Txn.sender, spender)] = value
        arc4.emit("arc200_Approval", arc4.Address(Txn.sender), arc4.Address(spender), value)
        mbr_paid(before, UInt64(0))
        return True

    # ------------------------------------------------------------ admin, UA ledger
    @arc4.abimethod
    def mint(self, to: Account, amount: arc4.UInt256) -> None:
        before = Global.current_application_address.min_balance
        assert Txn.sender == self.admin.value, "mint: admin only"
        supply = self.supply.value + amount.as_biguint()
        assert supply <= U128_MAX, "mint: supply above 2^128 - 1"
        self.supply.value = supply
        self._credit(addr_holder(to), amount.as_biguint())
        arc4.emit("arc200_Transfer", arc4.Address(Global.zero_address), arc4.Address(to), amount)
        mbr_paid(before, UInt64(0))

    @arc4.abimethod
    def transfer_to_ua(self, id: Bytes32, amount: arc4.UInt256) -> None:
        """The sender's native balance → UA `id` (NEAR `transfer_to_ua`, EVM `transferToUA`)."""
        before = Global.current_application_address.min_balance
        self._move(addr_holder(Txn.sender), Holder(arc4.UInt8(KIND_UA), id), amount.as_biguint())
        mbr_paid(before, UInt64(0))

    @arc4.abimethod(readonly=True)
    def ua_balance_of(self, id: Bytes32) -> arc4.UInt256:
        return self.ua.get(id, default=arc4.UInt256(0))

    # ------------------------------------------------------------ signed entries (§3.4 names, op codes)
    @arc4.abimethod
    def mtx_pay(self, op: MetaOp, auth: Bytes, open_payee: Account) -> None:
        """Op 0 with a pay_ref. Open mode (CTR-MTX-0027 step 5): when the caller is an app and `op.to == op.relayer ==`
        its address (the router), `open_payee` (the relayer that submitted the outer group) is paid; else `op.to`."""
        before = Global.current_application_address.min_balance
        payee = op.to
        if (
            called_by_app()
            and op.to.kind.as_uint64() == KIND_ADDRESS
            and op.to.id == op.relayer
            and op.relayer.bytes == Txn.sender.bytes
        ):
            payee = addr_holder(open_payee)
        forwarded = self._value(op, auth, UInt64(OP_PAY), payee)
        mbr_paid(before, forwarded)

    @arc4.abimethod
    def mtx_pay_meta(self, op: MetaOp, auth: Bytes, salt: Bytes32, meta: Bytes) -> None:
        """CTR-MTX-0026: the plain pay of `pay_ref = metaPayId(salt, meta)` on `payLane(pay_ref)` at nonce 0; `meta`
        never parsed, logged in `PaymentMeta` before `PaymentSettled`."""
        before = Global.current_application_address.min_balance
        assert (
            op.pay_ref == meta_pay_id(salt, meta) and op.lane == pay_lane(op.pay_ref) and op.nonce.as_uint64() == 0
        ), "pay-meta shape (pay_ref = metaPayId(salt, meta), lane = payLane, nonce 0)"
        arc4.emit("PaymentMeta", op.pay_ref, arc4.DynamicBytes(meta))
        forwarded = self._value(op, auth, UInt64(OP_PAY), op.to)
        mbr_paid(before, forwarded)

    @arc4.abimethod
    def mtx_transfer(self, op: MetaOp, auth: Bytes) -> None:
        before = Global.current_application_address.min_balance
        forwarded = self._value(op, auth, UInt64(OP_TRANSFER), op.to)
        mbr_paid(before, forwarded)

    @arc4.abimethod
    def mtx_execute_transfer(self, op: MetaOp, auth: Bytes) -> None:
        before = Global.current_application_address.min_balance
        forwarded = self._value(op, auth, UInt64(OP_EXECUTE_TRANSFER), op.to)
        mbr_paid(before, forwarded)

    @arc4.abimethod(readonly=True)
    def mbr_needed(self, op: MetaOp) -> UInt64:
        """This app's part of a value entry's exact payment: its new lane box and `op.to`'s new balance box (for an
        open-mode pay ask with `to` = the open payee); a trade leg (op 1): its order box and the DEX's new balance box.
        A payer verified by the account app adds that app's `verify_mbr` (a UA's first signed op opens its record)."""
        if op.op.as_uint64() == OP_TRADE:
            return self._trade_need(op.to)
        return self._need(op.from_, op.lane, op.to)

    # ------------------------------------------------------------ DEX legs (T14; §4.1, §4.7; CTR-DEX-0009 / -0010)
    @arc4.abimethod
    def mtx_trade(self, op: MetaOp, auth: Bytes, order: Order) -> None:
        """Op 1, a settlement leg, pulled only by the order's DEX: an app (an inner call from it) whose address is
        `op.to` and `op.relayer` — the token's open mode never applies. Fill-or-kill: the whole `sell_amount` moves from
        the seller into the DEX's balance; `extra = sha256(ARC-4(order))`, the order sells this token, `pay_ref` zero,
        the order `(from, lane, nonce)` open and ≥ its `min_nonce`, then closed for good; a value op (account `verify`,
        POLICY_PASSKEY_FOR_VALUE). MBR: the order box and the DEX's balance box when new."""
        before = Global.current_application_address.min_balance
        assert called_by_app(), "a leg is pulled only by an app, the order's DEX"
        dex = addr_holder(Txn.sender)
        assert op.op.as_uint64() == OP_TRADE, "wrong op code"
        assert op.to == dex and op.relayer.bytes == Txn.sender.bytes, (
            "a leg is pulled only by the order's DEX (to = relayer = caller)"
        )
        assert order.sell_token.as_uint64() == Global.current_application_id.id, "order sells another token"
        amount = op.amount.as_biguint()
        assert amount == order.sell_amount.as_biguint() and amount > 0, "fill-or-kill: op amount = sell_amount"
        assert op.pay_ref == zero(), "a trade leg carries no pay_ref"
        assert op.extra == order_hash(order), "extra is not sha256 of the order"
        assert Global.latest_timestamp <= order.expiry.as_uint64(), "order expired"
        check_envelope(op)
        key = self._open_order(op.from_, op.lane, op.nonce.as_uint64())
        d = digest(op)
        fwd = signed_by(
            self.account_app.value, arc4.arc4_signature(VERIFY), op.from_, d, auth, rest(self._trade_need(dex))
        )
        self.orders[key] = arc4.UInt8(FILLED)
        arc4.emit("OrderFilled", op.from_, arc4.Address(Txn.sender), op.lane, op.nonce, arc4.UInt256(amount), d)
        self._move(op.from_, dex, amount)
        mbr_paid(before, fwd)

    @arc4.abimethod
    def mtx_cancel(self, op: MetaOp, auth: Bytes, target_lane: Bytes32, target_nonce: arc4.UInt64) -> None:
        """Op 14: closes the open order `(from, target_lane, target_nonce)` for good (a filled, cancelled or voided one
        is refused: no effect for a no-op). Moves no value (account `verify_key`). MBR: the order box."""
        before = Global.current_application_address.min_balance
        admin_shape(op, UInt64(OP_CANCEL), target_lane.bytes + target_nonce.bytes)
        key = self._open_order(op.from_, target_lane, target_nonce.as_uint64())
        fwd = signed_by(
            self.account_app.value,
            arc4.arc4_signature(VERIFY_KEY),
            op.from_,
            digest(op),
            auth,
            rest(UInt64(MBR_ORDER_BOX)),
        )
        self.orders[key] = arc4.UInt8(CANCELLED)
        arc4.emit("OrderCancelled", op.from_, target_lane, target_nonce)
        mbr_paid(before, fwd)

    @arc4.abimethod
    def mtx_invalidate_nonces(self, op: MetaOp, auth: Bytes, lane: Bytes32, min_nonce: arc4.UInt64) -> None:
        """Op 15: voids the holder's orders on `lane` below `min_nonce` (< 2^63, CTR-DEX-0010; strictly increasing: a
        repeat is a no-op, refused). Moves no value (account `verify_key`). MBR: the min_nonce box once per lane."""
        before = Global.current_application_address.min_balance
        admin_shape(op, UInt64(OP_INVALIDATE_NONCES), lane.bytes + min_nonce.bytes)
        n = min_nonce.as_uint64()
        assert n < MIN_NONCE_CAP, "min_nonce must be below 2^63"
        key = lane_key(op.from_, lane)
        assert n > self.min_nonces.get(key, default=UInt64(0)), "min_nonce only increases"
        need = UInt64(0) if key in self.min_nonces else UInt64(MBR_LANE_BOX)
        fwd = signed_by(self.account_app.value, arc4.arc4_signature(VERIFY_KEY), op.from_, digest(op), auth, rest(need))
        self.min_nonces[key] = n
        arc4.emit("NoncesInvalidated", op.from_, lane, min_nonce)
        mbr_paid(before, fwd)

    @arc4.abimethod(readonly=True)
    def filled(self, kind: arc4.UInt8, holder: Bytes32, lane: Bytes32, nonce: arc4.UInt64) -> bool:
        """The order `(holder, lane, nonce)` was filled (by a trade leg)."""
        st = self.orders.get(order_key(Holder(kind, holder), lane, nonce.as_uint64()), default=arc4.UInt8(0))
        return st.as_uint64() == FILLED

    @arc4.abimethod(readonly=True)
    def min_nonce(self, kind: arc4.UInt8, holder: Bytes32, lane: Bytes32) -> UInt64:
        return self.min_nonces.get(lane_key(Holder(kind, holder), lane), default=UInt64(0))

    @arc4.abimethod(readonly=True)
    def account(self) -> UInt64:
        return self.account_app.value

    @arc4.abimethod(readonly=True)
    def lane_nonce(self, kind: arc4.UInt8, holder: Bytes32, lane: Bytes32) -> UInt64:
        return self.lanes.get(lane_key(Holder(kind, holder), lane), default=UInt64(0))

    # ------------------------------------------------------------ internals
    @subroutine
    def _open_order(self, h: Holder, lane: Bytes32, nonce: UInt64) -> Bytes32:
        """The order `(h, lane, nonce)` is open (not filled, not cancelled, not below `min_nonce`): its box key."""
        key = order_key(h, lane, nonce)
        st = self.orders.get(key, default=arc4.UInt8(0)).as_uint64()
        assert st != FILLED, "order filled"
        assert st != CANCELLED, "order cancelled"
        assert nonce >= self.min_nonces.get(lane_key(h, lane), default=UInt64(0)), "order nonce below min_nonce"
        return key

    @subroutine
    def _trade_need(self, dex: Holder) -> UInt64:
        need = UInt64(MBR_ORDER_BOX)
        if not self._exists(dex):
            need += MBR_AMOUNT_BOX
        return need

    @subroutine
    def _need(self, frm: Holder, lane: Bytes32, payee: Holder) -> UInt64:
        need = UInt64(0)
        if lane_key(frm, lane) not in self.lanes:
            need += MBR_LANE_BOX
        if not self._exists(payee):
            need += MBR_AMOUNT_BOX
        return need

    @subroutine
    def _value(self, o: MetaOp, auth: Bytes, code: UInt64, payee: Holder) -> UInt64:
        """Every value entry: op code and pay_ref rule, the signed op (rules 1, 2, 7; §4.3, §4.6), the payee (rule
        12), the payer's lane at `nonce` (rule 6), the move, then MetaTransactionExecuted and (pay_ref ≠ 0)
        PaymentSettled. Returns the MBR forwarded to the account app."""
        assert o.op.as_uint64() == code, "wrong op code"
        if code == OP_PAY:
            assert o.pay_ref != zero(), "mtx_pay needs a pay_ref"
        if code == OP_TRANSFER:
            assert o.pay_ref == zero(), "mtx_transfer carries no pay_ref"
        check_envelope(o)
        d = digest(o)
        forwarded = UInt64(0)
        if o.from_.kind.as_uint64() == KIND_ADDRESS and auth.length == 64:
            assert verify_native(Account(o.from_.id.bytes), d, auth), "bad signature"
        else:
            paid, need = mbr_payment(), self._need(o.from_, o.lane, payee)
            assert paid >= need, "MBR payment must equal the new boxes' MBR exactly"
            forwarded = paid - need
            account_verify(self.account_app.value, o.from_, d, auth, forwarded)
        assert o.amount.as_biguint() > 0, "The amount should be a positive number"
        assert o.from_.bytes != payee.bytes, "Sender and receiver should be different"
        key = lane_key(o.from_, o.lane)
        nonce = self.lanes.get(key, default=UInt64(0))
        assert nonce == o.nonce.as_uint64(), "wrong lane nonce"
        self.lanes[key] = nonce + 1
        arc4.emit("MetaTransactionExecuted", o.from_, arc4.Address(Txn.sender), o.lane, o.nonce, d)
        self._move(o.from_, payee, o.amount.as_biguint())
        if o.pay_ref != zero():
            arc4.emit("PaymentSettled", o.from_, payee, arc4.UInt256(o.amount.as_biguint()), o.pay_ref)
        return forwarded

    @subroutine
    def _exists(self, h: Holder) -> bool:
        if h.kind.as_uint64() == KIND_ADDRESS:
            return Account(h.id.bytes) in self.balances
        return h.id in self.ua

    @subroutine
    def _credit(self, h: Holder, amount: BigUInt) -> None:
        if h.kind.as_uint64() == KIND_ADDRESS:
            a = Account(h.id.bytes)
            assert a != Global.current_application_address, "token refuses a transfer to the token itself"
            self.balances[a] = arc4.UInt256(self.balances.get(a, default=arc4.UInt256(0)).as_biguint() + amount)
        else:
            assert h.kind.as_uint64() == KIND_UA, "unknown holder kind"
            self.ua[h.id] = arc4.UInt256(self.ua.get(h.id, default=arc4.UInt256(0)).as_biguint() + amount)
            self.ua_total.value += amount

    @subroutine
    def _move(self, frm: Holder, to: Holder, amount: BigUInt) -> None:
        """Debit, credit, events: `arc200_Transfer` between the native views (a UA side shows as the app address),
        `UaTransfer` when a side is a UA."""
        if frm.kind.as_uint64() == KIND_ADDRESS:
            a = Account(frm.id.bytes)
            have = self.balances.get(a, default=arc4.UInt256(0)).as_biguint()
            assert have >= amount, "insufficient balance"
            self.balances[a] = arc4.UInt256(have - amount)
        else:
            have = self.ua.get(frm.id, default=arc4.UInt256(0)).as_biguint()
            assert have >= amount, "insufficient balance"
            self.ua[frm.id] = arc4.UInt256(have - amount)
            self.ua_total.value -= amount
        self._credit(to, amount)
        old, new = native_view(frm), native_view(to)
        if old != new:
            arc4.emit("arc200_Transfer", arc4.Address(old), arc4.Address(new), arc4.UInt256(amount))
        if frm.kind.as_uint64() == KIND_UA or to.kind.as_uint64() == KIND_UA:
            arc4.emit("UaTransfer", frm, to, arc4.UInt256(amount))


@subroutine
def called_by_app() -> bool:
    """An inner call whose sender is the calling app's own address (not an account rekeyed to that app)."""
    return Global.caller_application_id != 0 and Txn.sender == Global.caller_application_address


@subroutine
def addr_holder(a: Account) -> Holder:
    return Holder(arc4.UInt8(KIND_ADDRESS), Bytes32.from_bytes(a.bytes))


@subroutine
def native_view(h: Holder) -> Account:
    return Account(h.id.bytes) if h.kind.as_uint64() == KIND_ADDRESS else Global.current_application_address


@subroutine
def order_key(h: Holder, lane: Bytes32, nonce: UInt64) -> Bytes32:
    """Order box name body (after the `o` prefix): `sha256(kind ‖ holder ‖ lane ‖ nonce)`."""
    return Bytes32.from_bytes(op.sha256(h.bytes + lane.bytes + op.itob(nonce)))


@subroutine
def order_hash(o: Order) -> Bytes32:
    return Bytes32.from_bytes(op.sha256(o.bytes))


@subroutine
def admin_shape(o: MetaOp, code: UInt64, params: Bytes) -> None:
    """A cancel / invalidate (as the revoke): `to = from`; amount, pay_ref, lane and nonce zero; `extra` = sha256 of
    the ARC-4 parameters; rules 1, 2, 7. A replay is refused by the state (closed order, min_nonce not raised)."""
    assert (
        o.op.as_uint64() == code
        and o.to == o.from_
        and o.amount.as_biguint() == 0
        and o.pay_ref == zero()
        and o.lane == zero()
        and o.nonce.as_uint64() == 0
    ), "cancel / invalidate shape (to = from; amount, pay_ref, lane and nonce zero)"
    assert o.extra.bytes == op.sha256(params), "extra is not sha256 of the parameters"
    check_envelope(o)


@subroutine
def allowance_key(owner: Account, spender: Account) -> Bytes32:
    return Bytes32.from_bytes(op.sha256(owner.bytes + spender.bytes))
