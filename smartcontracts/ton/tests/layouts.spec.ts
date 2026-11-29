// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Golden layouts (round ton-tolk, step 1): frozen from the Tact 1.6.13 build before the port, so any change of a wire
// layout, an emitted event, a getter's stack shape or the keccak commitments turns this file red.
// UPDATE_LAYOUTS=1 npx jest tests/layouts.spec.ts rewrites vectors/ton-layouts.json (only ever from the Tact build).
import { Address, beginCell, Cell, Dictionary, toNano, TupleItem } from "@ton/core";
import { internal } from "@ton/sandbox";
import { sign } from "@ton/crypto";
import "@ton/test-utils";
import { existsSync, readFileSync, writeFileSync } from "fs";
import { join } from "path";
import { setup, signedPay } from "./fixture";
import { decode, encode, FIXED, hex, nameOf, schemaOf, SCHEMAS } from "./layouts";
import {
  metaOpCell,
  OP,
  payMetaParams,
  randomU256,
  snakeCell,
  stateInitCell,
  subject,
  tonConnectAuth,
  tradeParamsCell,
} from "./helpers";

// The contract classes and the store/load functions of the build under test.
const W: any = {
  ...require("../build/jetton/jetton_ScaasJettonWallet"),
  ...require("../build/dex/dex_ScaasDex"),
  ...require("../build/mandate/mandate_Mandate"),
  ...require("../build/relayfee/relayfee_RelayExecutor"),
  ...require("../build/relayfee/relayfee_ScaasRelayFee"),
  ...require("../build/testkit/testkit_ActFail"),
};

const FILE = join(__dirname, "..", "vectors", "ton-layouts.json");
const UPDATE = !!process.env.UPDATE_LAYOUTS || !existsSync(FILE);
const golden: any = UPDATE ? { messages: {}, getters: {}, values: {} } : JSON.parse(readFileSync(FILE, "utf8"));
afterAll(() => {
  if (UPDATE) writeFileSync(FILE, JSON.stringify(golden, null, 2) + "\n");
});
const pin = (part: string, key: string, v: any) => {
  if (UPDATE) golden[part][key] = v;
  expect(v).toEqual(golden[part][key]);
};

/// A stack, as types only (tuples nested): the shape a reader of the getter depends on.
function shape(items: TupleItem[]): string[] {
  return items.map((i) => (i.type === "tuple" ? `tuple[${shape(i.items).join(",")}]` : i.type));
}

const u256 = (c: Cell) => BigInt("0x" + c.hash().toString("hex"));
const FEE = 25n;

/// Shared state: one token, its wallets, a DEX with a resting leg, a Mandate, the router, and the test target.
async function world() {
  const f = await setup();
  const token = await f.newToken("A");
  const B = await f.newToken("B");
  const alice = await subject(1);
  const bob = await subject(2);
  const carol = await subject(3);
  const mallory = await subject(9);
  for (const s of [alice, carol, mallory]) await f.mint(token, s.address, 1000n);
  await f.mint(B, bob.address, 1000n);
  const aw = await f.walletOf(token, alice.address);
  const cw = await f.walletOf(token, carol.address);
  const router = f.bc.openContract(await W.ScaasRelayFee.fromInit());
  await router.send(f.admin.getSender(), { value: toNano("1") }, null);
  const dex = f.bc.openContract(
    await W.ScaasDex.fromInit(
      f.admin.address,
      0n,
      Dictionary.empty(),
      Dictionary.empty(),
      Dictionary.empty(),
      Dictionary.empty(),
    ),
  );
  await dex.send(f.admin.getSender(), { value: toNano("1") }, null);
  await dex.send(
    f.admin.getSender(),
    { value: toNano("0.05") },
    { $$type: "SetMarket", a: token.address, b: B.address, enabled: true, makerPpm: 1000n, takerPpm: 2000n },
  );
  const walletInit = async (owner: Address) => {
    const i = (
      await W.ScaasJettonWallet.fromInit(
        owner,
        token.address,
        0n,
        0n,
        null,
        Dictionary.empty(),
        Dictionary.empty(),
        0n,
        0n,
        0n,
      )
    ).init!;
    return { $$type: "StateInit" as const, code: i.code!, data: i.data! };
  };
  /// `s`'s signed `set_key` (clear) on its own wallet `w`, its excess to `response`; `signer` signs.
  const signedCall = (s: any, w: Address, response: Address, signer = s) => {
    const op = metaOpCell({
      network: f.network,
      op: OP.set_key,
      amount: 0n,
      nonce: 0n,
      validUntil: 1_800_000_600,
      contract: w,
      from: s.address,
      to: s.address,
      relayer: null,
      payRef: 0n,
      lane: randomU256(),
      extra: 0n,
    });
    const auth = tonConnectAuth(signer.kp, s.address, 1_800_000_000, "pay.scaas.example", op);
    return encode("SignedOp", {
      op,
      auth,
      params: null,
      stateInit: s.stateInit,
      responseDestination: response,
      forwardTon: 0n,
      matchWith: 0n,
    });
  };
  /// The RelayCall (frozen layout) of `payer`'s router-bound payment for a `set_key` of carol's.
  const relayCall = async (payer: any, signer = carol) => {
    const salt = randomU256();
    const exec = await router.getGetExecutor(payer.address, salt);
    const call = signedCall(carol, cw.address, exec, signer);
    const pw = await f.walletOf(token, payer.address);
    const ref = await router.getGetRelayRef(cw.address, call, salt);
    const sp = signedPay(
      payer,
      {
        contract: pw.address,
        to: router.address,
        relayer: router.address,
        amount: FEE,
        network: f.network,
        payRef: ref,
        lane: await pw.getGetPayLane(ref),
      },
      { responseDestination: router.address },
    );
    const fields = {
      target: cw.address,
      targetInit: await walletInit(carol.address),
      call,
      salt,
      payWallet: pw.address,
      payOp: sp.op,
      payAuth: sp.body.auth,
      payStateInit: payer.stateInit,
      master: token.address,
      deadline: BigInt(f.bc.now! + 600),
    };
    return { ref, exec, fields, body: encode("RelayCall", fields) };
  };
  const raw = (from: Address, to: Address, body: Cell, value = toNano("0.3")) =>
    f.bc.sendMessage(internal({ from, to, value, body }));
  return { ...f, token, B, alice, bob, carol, mallory, aw, cw, router, dex, walletInit, signedCall, relayCall, raw };
}

describe("golden layouts (frozen from Tact 1.6.13)", () => {
  it("encoder golden: every message and event, byte for byte", () => {
    for (const key of Object.keys(FIXED)) {
      const name = schemaOf(key);
      const frozen = encode(name, FIXED[key]);
      const built = beginCell()
        .store(W["store" + name]({ $$type: name, ...FIXED[key] }))
        .endCell();
      expect([key, hex(built)]).toEqual([key, hex(frozen)]);
      // strict decode then re-encode is the identity (the decoder the emit golden uses)
      expect(hex(encode(name, decode(name, frozen)))).toBe(hex(frozen));
      pin("messages", key, hex(frozen));
    }
    expect(Object.keys(SCHEMAS).every((n) => Object.keys(FIXED).some((k) => schemaOf(k) === n))).toBe(true);
  });

  it("contract parse golden: node-built bodies in the frozen layout are accepted, misplaced fields refused", async () => {
    const w = await world();
    const { bc, relayer, network, aw, alice, bob } = w;
    const ok = (txs: any[], to: Address) => expect(txs).toHaveTransaction({ to, success: true });
    const no = (txs: any[], to: Address) => expect(txs).toHaveTransaction({ to, success: false });
    // SignedOp: positive control, then the tail inline (no ref), then two tail fields swapped
    const pay = (lane = randomU256()) =>
      signedPay(
        alice,
        { contract: aw.address, to: bob.address, amount: 1n, network, lane },
        { responseDestination: relayer.address },
      ).body;
    ok((await w.raw(relayer.address, aw.address, encode("SignedOp", pay()))).transactions, aw.address);
    const p = pay();
    const inline = beginCell()
      .storeUint(SCHEMAS.SignedOp.op, 32)
      .storeRef(p.op)
      .storeRef(p.auth)
      .storeMaybeRef(p.params)
      .storeMaybeRef(p.stateInit)
      .storeAddress(p.responseDestination)
      .storeCoins(p.forwardTon)
      .storeUint(p.matchWith, 256)
      .endCell();
    no((await w.raw(relayer.address, aw.address, inline)).transactions, aw.address);
    // params and stateInit swapped: the wallet (its key bound above) reads the StateInit as a pay-meta `params`
    const q = { ...pay(), params: null, stateInit: alice.stateInit };
    const swapped = beginCell()
      .storeUint(SCHEMAS.SignedOp.op, 32)
      .storeRef(q.op)
      .storeRef(q.auth)
      .storeRef(
        beginCell()
          .storeMaybeRef(q.stateInit)
          .storeMaybeRef(q.params)
          .storeAddress(q.responseDestination)
          .storeCoins(q.forwardTon)
          .storeUint(q.matchWith, 256)
          .endCell(),
      )
      .endCell();
    no((await w.raw(relayer.address, aw.address, swapped)).transactions, aw.address);
    // MandatePay: positive control (a delegate pay reaches the caps: exit 723 = payee not listed, so parsed),
    // then the signature in a ref (refused at parse: cell underflow)
    const delegate = Buffer.alloc(32, 0x44);
    const { keyPairFromSeed } = require("@ton/crypto");
    const dk = keyPairFromSeed(delegate);
    const mandate = bc.openContract(
      await W.Mandate.fromInit(
        alice.address,
        w.token.address,
        {
          $$type: "MandateState",
          revoked: false,
          periodStart: 0n,
          spent: 0n,
          balance: 0n,
          terms: {
            $$type: "MandateTerms",
            perPayment: 1n,
            perPeriod: 1n,
            periodSeconds: 1n,
            expiresAt: BigInt(bc.now! + 86400),
          },
          ownerPubkey: 1n,
          delegatePubkey: BigInt("0x" + dk.publicKey.toString("hex")),
        },
        Dictionary.empty(),
        Dictionary.empty(),
        Dictionary.empty(),
        0n,
        Dictionary.empty(),
      ),
    );
    await mandate.send(w.admin.getSender(), { value: toNano("0.1") }, null);
    const mop = metaOpCell({
      network,
      op: OP.mandate_pay,
      amount: 1n,
      nonce: 0n,
      validUntil: bc.now! + 600,
      contract: mandate.address,
      from: mandate.address,
      to: bob.address,
      payRef: 1n,
      lane: 1n,
      extra: 0n,
    });
    const sig = sign(mop.hash(), dk.secretKey);
    const mp = encode("MandatePay", { op: mop, signature: sig, responseDestination: relayer.address });
    expect((await w.raw(relayer.address, mandate.address, mp)).transactions).toHaveTransaction({
      to: mandate.address,
      exitCode: 723,
    });
    const sigInRef = beginCell()
      .storeUint(SCHEMAS.MandatePay.op, 32)
      .storeRef(mop)
      .storeRef(beginCell().storeBuffer(sig).endCell())
      .storeAddress(relayer.address)
      .endCell();
    expect((await w.raw(relayer.address, mandate.address, sigInRef)).transactions).toHaveTransaction({
      to: mandate.address,
      success: false,
      exitCode: 9,
    });
    // RelayCall: positive control (released), then targetInit moved into the tail
    const rc = await w.relayCall(alice);
    const value = await w.router.getGetRelayValue(rc.body);
    const r = await w.raw(relayer.address, w.router.address, rc.body, value);
    ok(r.transactions, w.router.address);
    expect(r.transactions).toHaveTransaction({ from: rc.exec, to: w.cw.address, success: true });
    const rc2 = await w.relayCall(alice);
    const f2 = rc2.fields;
    const moved = beginCell()
      .storeUint(SCHEMAS.RelayCall.op, 32)
      .storeAddress(f2.target)
      .storeRef(
        beginCell()
          .storeRef(f2.call)
          .storeUint(f2.salt, 256)
          .storeAddress(f2.payWallet)
          .storeRef(f2.payOp)
          .storeRef(f2.payAuth)
          .storeMaybeRef(f2.payStateInit)
          .storeAddress(f2.master)
          .storeUint(f2.deadline, 32)
          .endCell(),
      )
      .storeRef(f2.targetInit.code)
      .storeRef(f2.targetInit.data)
      .endCell();
    no((await w.raw(relayer.address, w.router.address, moved, value)).transactions, w.router.address);
    // RelayRefund: parsed (an unknown escrow: 744), and truncated (refused at parse: 9)
    const rr = encode("RelayRefund", { from: alice.address, ref: 1n });
    expect((await w.raw(relayer.address, w.router.address, rr)).transactions).toHaveTransaction({
      to: w.router.address,
      exitCode: 744,
    });
    const cut = beginCell()
      .storeUint(SCHEMAS.RelayRefund.op, 32)
      .storeAddress(alice.address)
      .storeUint(1, 255)
      .endCell();
    expect((await w.raw(relayer.address, w.router.address, cut)).transactions).toHaveTransaction({
      to: w.router.address,
      exitCode: 9,
    });
  });

  it("emit golden: every event decodes strictly in its frozen layout and re-encodes to the same bytes", async () => {
    const w = await world();
    const { relayer, network, aw, alice, bob } = w;
    const seen: Record<string, number> = {};
    const check = (txs: any[]) => {
      for (const t of txs)
        for (const m of t.outMessages.values()) {
          if (m.info.type !== "external-out") continue;
          const name = nameOf(m.body)!;
          expect(name).toBeDefined();
          expect(hex(encode(name, decode(name, m.body)))).toBe(hex(m.body));
          seen[name] = (seen[name] ?? 0) + 1;
        }
    };
    // wallet: MetaTransactionExecuted, PaymentMeta, PaymentSettled
    const meta = snakeCell(Buffer.from("golden"));
    const salt = 5n;
    const payRef = await aw.getGetMetaPayId(salt, meta);
    const sp = signedPay(
      alice,
      { contract: aw.address, to: bob.address, amount: 3n, network, payRef, lane: await aw.getGetPayLane(payRef) },
      { params: payMetaParams(salt, meta), responseDestination: relayer.address },
    );
    check((await w.raw(relayer.address, aw.address, encode("SignedOp", sp.body), toNano("0.15"))).transactions);
    // DEX: TradeSettled (two legs, the second matching the first)
    const leg = (who: any, wallet: Address, tin: Address, tout: Address, matchWith = 0n) => {
      const params = tradeParamsCell({
        tokenIn: tin,
        tokenOut: tout,
        minOut: 1n,
        maxFeePpm: 3000,
        forwardTon: toNano("0.2"),
      });
      return signedPay(
        who,
        {
          contract: wallet,
          to: w.dex.address,
          amount: 100n,
          network,
          op: OP.trade,
          extra: u256(params),
          validUntil: w.bc.now! + 600,
        },
        { params, matchWith, forwardTon: toNano("0.2"), responseDestination: relayer.address },
      );
    };
    const wB = await w.walletOf(w.B, bob.address);
    const la = leg(alice, aw.address, w.token.address, w.B.address);
    check((await w.raw(relayer.address, aw.address, encode("SignedOp", la.body), toNano("0.35"))).transactions);
    const lb = leg(bob, wB.address, w.B.address, w.token.address, BigInt("0x" + la.digest.toString("hex")));
    check((await w.raw(relayer.address, wB.address, encode("SignedOp", lb.body), toNano("0.35"))).transactions);
    // router: RelayFeePaid (a served set_key), RelayFeeRefunded (a call the target refuses)
    for (const signer of [w.carol, w.mallory]) {
      const rc = await w.relayCall(w.alice, signer);
      check(
        (await w.raw(relayer.address, w.router.address, rc.body, await w.router.getGetRelayValue(rc.body)))
          .transactions,
      );
    }
    expect(Object.keys(seen).sort()).toEqual(
      [
        "MetaTransactionExecuted",
        "PaymentMeta",
        "PaymentSettled",
        "RelayFeePaid",
        "RelayFeeRefunded",
        "TradeSettled",
      ].sort(),
    );
  });

  it("getter shape golden: every getter's stack (types, slot count) on a fixed state", async () => {
    const w = await world();
    const { bc, alice, aw } = w;
    const get = async (a: Address, m: string, args: TupleItem[] = []) =>
      shape((await bc.runGetMethod(a, m, args)).stack);
    const addr = (x: Address): TupleItem => ({ type: "slice", cell: beginCell().storeAddress(x).endCell() });
    const int = (x: bigint): TupleItem => ({ type: "int", value: x });
    const cell = (c: Cell): TupleItem => ({ type: "cell", cell: c });
    const mandate = bc.openContract(
      await W.Mandate.fromInit(
        alice.address,
        w.token.address,
        {
          $$type: "MandateState",
          revoked: false,
          periodStart: 0n,
          spent: 0n,
          balance: 0n,
          terms: { $$type: "MandateTerms", perPayment: 1n, perPeriod: 1n, periodSeconds: 1n, expiresAt: 1n },
          ownerPubkey: 1n,
          delegatePubkey: 2n,
        },
        Dictionary.empty(),
        Dictionary.empty(),
        Dictionary.empty(),
        0n,
        Dictionary.empty(),
      ),
    );
    await mandate.send(w.admin.getSender(), { value: toNano("0.1") }, null);
    const act = bc.openContract(await W.ActFail.fromInit(0n));
    await act.send(w.admin.getSender(), { value: toNano("0.1") }, null);
    // a resting DEX leg, for get_order's non-null shape
    const params = tradeParamsCell({
      tokenIn: w.token.address,
      tokenOut: w.B.address,
      minOut: 1n,
      maxFeePpm: 3000,
      forwardTon: toNano("0.2"),
    });
    const leg = signedPay(
      alice,
      {
        contract: aw.address,
        to: w.dex.address,
        amount: 10n,
        network: w.network,
        op: OP.trade,
        extra: u256(params),
        validUntil: bc.now! + 600,
      },
      { params, forwardTon: toNano("0.2"), responseDestination: w.relayer.address },
    );
    await w.raw(w.relayer.address, aw.address, encode("SignedOp", leg.body), toNano("0.35"));
    const order = BigInt("0x" + leg.digest.toString("hex"));
    const rc = await w.relayCall(alice);
    const rows: [string, Address, string, TupleItem[]][] = [
      ["master", w.token.address, "get_jetton_data", []],
      ["master", w.token.address, "get_wallet_address", [addr(alice.address)]],
      ["wallet", aw.address, "get_wallet_data", []],
      ["wallet", aw.address, "get_lane_nonce", [int(1n)]],
      ["wallet", aw.address, "get_owner_pubkey", []],
      ["wallet", aw.address, "get_passkey", []],
      ["wallet", aw.address, "get_meta_pay_id", [int(1n), cell(snakeCell(Buffer.from("x")))]],
      ["wallet", aw.address, "get_pay_lane", [int(1n)]],
      ["mandate", mandate.address, "get_state", []],
      ["mandate", mandate.address, "get_wallet", []],
      ["mandate", mandate.address, "get_lane_nonce", [int(1n)]],
      ["dex", w.dex.address, "get_order", [int(order)]],
      ["dex/none", w.dex.address, "get_order", [int(1n)]],
      ["dex", w.dex.address, "get_fees", [addr(w.token.address)]],
      ["router", w.router.address, "get_relay_ref", [addr(alice.address), cell(rc.fields.call), int(1n)]],
      ["router", w.router.address, "get_executor", [addr(alice.address), int(1n)]],
      ["router/none", w.router.address, "get_pending", [addr(alice.address), int(1n)]],
      ["router", w.router.address, "get_escrow_state", [int(1n)]],
      ["router", w.router.address, "get_relay_value", [cell(rc.body)]],
      ["router", w.router.address, "get_refund_value", []],
      ["router", w.router.address, "get_exec_start", [cell(rc.fields.call), int(1n)]],
      ["router", w.router.address, "get_call_floor", []],
      ["router", w.router.address, "get_exec_keep", []],
      ["router", w.router.address, "get_codes", []],
      ["testkit", act.address, "counter", []],
    ];
    for (const [who, a, m, args] of rows) pin("getters", `${who}.${m}`, (await get(a, m, args)).join(","));
  });

  it("keccak golden: the code-independent commitments (relayRef, metaPayId, payLane) for fixed inputs", async () => {
    const w = await world();
    const target = Address.parse("0:" + "44".repeat(32));
    const call = beginCell()
      .storeUint(0x5b0a1d01, 32)
      .storeRef(beginCell().storeRef(beginCell().storeUint(1, 8).endCell()).endCell())
      .storeRef(beginCell().storeUint(2, 8).endCell())
      .endCell();
    const salt = BigInt("0x" + "5a".repeat(32));
    const x = (v: bigint) => "0x" + v.toString(16).padStart(64, "0");
    pin("values", "relayRef", x(await w.router.getGetRelayRef(target, call, salt)));
    const meta = snakeCell(Buffer.alloc(300, 0x62));
    const id = await w.aw.getGetMetaPayId(salt, meta);
    pin("values", "metaPayId", x(id));
    pin("values", "payLane", x(await w.aw.getGetPayLane(id)));
    expect(stateInitCell).toBeDefined();
  });
});
