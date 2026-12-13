// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Round ton-tolk: Tact's `x!!` threw 128 on null at run time; Tolk's `x!` checks nothing. Every Tact `!!` site became a
// `!= null` guard (the type checker then refuses a use without it, and scripts/build.js refuses `x!`) or an explicit
// `assert (x != null) throw E_NULL`. Each check whose null path no ported case reaches has its case here, so that removing
// the check turns a case red (scripts/mutants.js runs that removal). Ids are the `NULL-…` comments in contracts/*.tolk.
import { Address, beginCell, Cell, Dictionary, toNano } from "@ton/core";
import { internal } from "@ton/sandbox";
import "@ton/test-utils";
import { signedPay } from "./fixture";
import { newPasskey, OP, passkeyAuth, randomU256, tradeParamsCell } from "./helpers";
import { encode } from "./layouts";
import { world } from "./world";
import { ActFail, escrowCell, executorData, RelayExecutor, routerData, ScaasDex, ScaasRelayFee } from "./wrappers";

const E = { null: 128, balance: 711, params: 713, noKey: 709, shape: 741 };
const u = (c: Buffer | Cell) => BigInt("0x" + (c instanceof Cell ? c.hash() : c).toString("hex"));
const key = (from: Address, ref: bigint) => u(beginCell().storeAddress(from).storeUint(ref, 256).endCell());
const bounced = (body: Cell) => beginCell().storeUint(0xffffffff, 32).storeSlice(body.beginParse()).endCell();

describe("null checks of the Tolk port (Tact `!!` sites)", () => {
  it("bounce readers (review T-6): a wallet restores a bounced transfer or burn, the master a bounced mint", async () => {
    const w = await world();
    const owner = await w.bc.treasury("owner");
    await w.mint(w.token, owner.address, 10n);
    const ow = await w.walletOf(w.token, owner.address);
    const supply = async () => (await w.token.getGetJettonData()).totalSupply;
    const balance = async () => (await ow.getGetWalletData()).balance;
    const back = (from: Address, to: Address, body: Cell) =>
      w.bc.sendMessage(
        internal({ from, to, value: toNano("0.05"), bounce: false, bounced: true, body: bounced(body) }),
      );
    const transfer = encode("JettonTransferInternal", {
      queryId: 1n,
      amount: 3n,
      sender: owner.address,
      responseDestination: null,
      forwardTonAmount: 0n,
      forwardPayload: beginCell().storeBit(false).endCell().beginParse(),
    });
    await back(w.admin.address, ow.address, transfer);
    expect(await balance()).toBe(13n);
    const burn = encode("JettonBurnNotification", {
      queryId: 2n,
      amount: 4n,
      sender: owner.address,
      responseDestination: null,
    });
    await back(w.admin.address, ow.address, burn);
    expect(await balance()).toBe(17n);
    const s0 = await supply();
    await back(ow.address, w.token.address, transfer);
    expect(await supply()).toBe(s0 - 3n);
  });

  it("NULL-C1 / NULL-R1: a config param that must exist and does not fails closed with 128", async () => {
    const w = await world();
    const act = w.bc.openContract(await ActFail.fromInit(0n));
    await act.send(w.admin.getSender(), { value: toNano("0.1") }, null);
    const run = (n: bigint) =>
      w.bc.runGetMethod(act.address, "config_param_bits", [{ type: "int", value: n }]).then(
        (r) => ({ exit: r.exitCode, bits: r.stackReader.readNumber() }),
        (e) => ({ exit: e.exitCode as number, bits: -1 }),
      );
    expect(await run(19n)).toEqual({ exit: 0, bits: 32 }); // positive control: the global id
    expect((await run(9999n)).exit).toBe(E.null);
  });

  it("NULL-M1 / NULL-J2: a burn and a mint without a response address succeed and send no excess", async () => {
    const w = await world();
    const owner = await w.bc.treasury("owner");
    await w.mint(w.token, owner.address, 10n);
    const ow = await w.walletOf(w.token, owner.address);
    const supply = async () => (await w.token.getGetJettonData()).totalSupply;
    const before = await supply();
    const burn = await ow.send(
      owner.getSender(),
      { value: toNano("0.1") },
      { $$type: "JettonBurn", queryId: 1n, amount: 3n, responseDestination: null, customPayload: null },
    );
    expect(burn.transactions).toHaveTransaction({ from: ow.address, to: w.token.address, success: true });
    expect(burn.transactions).not.toHaveTransaction({ from: w.token.address, op: 0xd53276db });
    expect(await supply()).toBe(before - 3n);
    const withResponse = await ow.send(
      owner.getSender(),
      { value: toNano("0.1") },
      { $$type: "JettonBurn", queryId: 2n, amount: 1n, responseDestination: owner.address, customPayload: null },
    );
    expect(withResponse.transactions).toHaveTransaction({ from: w.token.address, to: owner.address, op: 0xd53276db });
    const mint = await w.token.send(
      w.admin.getSender(),
      { value: toNano("0.1") },
      { $$type: "Mint", queryId: 0n, to: owner.address, amount: 5n, responseDestination: null },
    );
    expect(mint.transactions).toHaveTransaction({ to: ow.address, success: true });
    expect(mint.transactions).not.toHaveTransaction({ from: ow.address, op: 0xd53276db });
    expect(await w.balanceOf(w.token, owner.address)).toBe(11n);
  });

  it("NULL-J4: a passkey assertion on a wallet with no passkey is refused (E_NO_KEY)", async () => {
    const w = await world();
    const pk = newPasskey();
    const sp = signedPay(
      w.alice,
      { contract: w.aw.address, to: w.bob.address, amount: 1n, network: w.network },
      { responseDestination: w.relayer.address },
    );
    const body = {
      ...sp.body,
      auth: passkeyAuth(pk.privateKey, "pay.scaas.example", "https://pay.scaas.example", sp.digest),
    };
    expect((await w.aw.send(w.relayer.getSender(), { value: toNano("0.15") }, body)).transactions).toHaveTransaction({
      to: w.aw.address,
      success: false,
      exitCode: E.noKey,
    });
  });

  it("NULL-J6 / NULL-J7: a trade and a set_key that need params and carry none are refused (E_PARAMS)", async () => {
    const w = await world();
    const params = tradeParamsCell({ tokenIn: w.token.address, tokenOut: w.B.address, minOut: 1n, maxFeePpm: 3000 });
    const send = async (op: number, extra: bigint) =>
      (
        await w.aw.send(
          w.relayer.getSender(),
          { value: toNano("0.35") },
          signedPay(
            w.alice,
            {
              contract: w.aw.address,
              to: w.dex.address,
              amount: op === OP.trade ? 5n : 0n,
              network: w.network,
              op,
              extra,
            },
            { params: null, forwardTon: toNano("0.2"), responseDestination: w.relayer.address },
          ).body,
        )
      ).transactions;
    expect(await send(OP.trade, u(params))).toHaveTransaction({ to: w.aw.address, success: false, exitCode: E.params });
    expect(await send(OP.set_key, 1n)).toHaveTransaction({ to: w.aw.address, success: false, exitCode: E.params });
    expect(await w.balanceOf(w.token, w.alice.address)).toBe(1000n);
  });

  it("NULL-MD2: a Mandate bounce naming no in-flight payout succeeds and restores nothing", async () => {
    const w = await world();
    const m = await w.mandate();
    const st = await m.getGetState();
    const body = encode("JettonTransfer", {
      queryId: 999n,
      amount: 40n,
      destination: w.bob.address,
      responseDestination: null,
      customPayload: null,
      forwardTonAmount: 0n,
      forwardPayload: beginCell().storeBit(false).asSlice(),
    });
    const r = await w.bc.sendMessage(
      internal({
        from: await m.getGetWallet(),
        to: m.address,
        value: toNano("0.01"),
        bounce: false,
        bounced: true,
        body: bounced(body),
      }),
    );
    expect(r.transactions).toHaveTransaction({ to: m.address, success: true });
    expect(await m.getGetState()).toEqual(st);
  });

  it("NULL-D1 / NULL-D4: a notification or a bounce from a stranger reaches the DEX, succeeds and moves nothing", async () => {
    const w = await world();
    const stranger = await w.bc.treasury("stranger");
    const note = await w.dex.send(
      stranger.getSender(),
      { value: toNano("0.1") },
      {
        $$type: "JettonNotification",
        queryId: 0n,
        amount: 1000n,
        sender: stranger.address,
        forwardPayload: beginCell().storeBit(false).asSlice(),
      },
    );
    expect(note.transactions).toHaveTransaction({ to: w.dex.address, success: true, outMessagesCount: 0 });
    const t = encode("JettonTransfer", {
      queryId: 0n,
      amount: 77n,
      destination: stranger.address,
      responseDestination: null,
      customPayload: null,
      forwardTonAmount: 0n,
      forwardPayload: beginCell().storeBit(false).asSlice(),
    });
    const b = await w.bc.sendMessage(
      internal({
        from: stranger.address,
        to: w.dex.address,
        value: toNano("0.01"),
        bounce: false,
        bounced: true,
        body: bounced(t),
      }),
    );
    expect(b.transactions).toHaveTransaction({ to: w.dex.address, success: true });
    expect(await w.dex.getGetFees(w.token.address)).toBe(0n); // NULL-D17: no fees yet reads 0
  });

  it("NULL-D3: a cancel naming an order the DEX does not hold succeeds and moves nothing", async () => {
    const w = await world();
    const lane = randomU256();
    const leg = w.leg(w.alice, w.aw.address, w.token.address, w.B.address, 10n, { lane });
    await w.aw.send(w.relayer.getSender(), { value: toNano("0.35") }, leg.body);
    const rv = signedPay(
      w.alice,
      {
        contract: w.aw.address,
        to: w.dex.address,
        amount: 0n,
        network: w.network,
        op: OP.revoke,
        lane,
        extra: randomU256(),
      },
      { forwardTon: toNano("0.2"), responseDestination: w.relayer.address },
    );
    const r = await w.aw.send(w.relayer.getSender(), { value: toNano("0.35") }, rv.body);
    expect(r.transactions).toHaveTransaction({ to: w.dex.address, op: 0x7362d09c, success: true });
    expect(await w.dex.getGetOrder(u(leg.digest))).not.toBeNull();
    expect(await w.balanceOf(w.token, w.alice.address)).toBe(990n);
  });

  it("NULL-D6 / NULL-D9: withdrawing fees never collected (E_BALANCE) and matching an unknown order (731) are refused", async () => {
    const w = await world();
    const wd = await w.dex.send(
      w.admin.getSender(),
      { value: toNano("0.2") },
      { $$type: "WithdrawFees", master: w.token.address, to: w.admin.address, amount: 1n },
    );
    expect(wd.transactions).toHaveTransaction({ to: w.dex.address, success: false, exitCode: E.balance });
    const leg = w.leg(w.alice, w.aw.address, w.token.address, w.B.address, 10n);
    await w.aw.send(w.relayer.getSender(), { value: toNano("0.35") }, leg.body);
    const m = await w.dex.send(
      w.admin.getSender(),
      { value: toNano("0.2") },
      { $$type: "Match", a: u(leg.digest), b: 1n },
    );
    expect(m.transactions).toHaveTransaction({ to: w.dex.address, success: false, exitCode: 731 });
  });

  it("NULL-D7: a leg for a pair with no market is refunded (the check sits inside parseLeg's try)", async () => {
    const w = await world();
    const C = await w.newToken("C");
    const leg = w.leg(w.alice, w.aw.address, w.token.address, C.address, 10n);
    const r = await w.aw.send(w.relayer.getSender(), { value: toNano("0.35") }, leg.body);
    expect(r.transactions).toHaveTransaction({ to: w.dex.address, op: 0x7362d09c, success: true });
    expect(await w.dex.getGetOrder(u(leg.digest))).toBeNull();
    expect(await w.balanceOf(w.token, w.alice.address)).toBe(1000n);
  });

  it("NULL-D10: two orders of a pair with no market (state no message can make) never match (731)", async () => {
    const w = await world();
    const order = (owner: Address, tin: Address, tout: Address) =>
      beginCell()
        .storeAddress(owner)
        .storeAddress(tin)
        .storeCoins(10n)
        .storeUint(w.bc.now! + 600, 64)
        .storeUint(0, 64)
        .storeRef(tradeParamsCell({ tokenIn: tin, tokenOut: tout, minOut: 1n, maxFeePpm: 3000 }))
        .endCell();
    const orders = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Cell());
    orders.set(1n, order(w.alice.address, w.token.address, w.B.address));
    orders.set(2n, order(w.bob.address, w.B.address, w.token.address));
    const dex = w.bc.openContract(
      await ScaasDex.fromInit(w.admin.address, 2n, Dictionary.empty(), Dictionary.empty(), orders, Dictionary.empty()),
    );
    await dex.send(w.admin.getSender(), { value: toNano("1") }, null);
    const m = await dex.send(w.admin.getSender(), { value: toNano("0.2") }, { $$type: "Match", a: 1n, b: 2n });
    expect(m.transactions).toHaveTransaction({ to: dex.address, success: false, exitCode: 731 });
  });

  it("NULL-R2: a payment that names no relayer is not router-bound (E_RELAY_SHAPE)", async () => {
    const w = await world();
    const rc = await w.relayCall(w.alice, w.carol, { relayer: null });
    const r = await w.raw(w.relayer.address, w.router.address, rc.body, toNano("2"));
    expect(r.transactions).toHaveTransaction({ to: w.router.address, success: false, exitCode: E.shape });
  });

  it("NULL-R4: a tagged payment into the router naming no escrow is handed back", async () => {
    const w = await world();
    const sp = signedPay(
      w.alice,
      { contract: w.aw.address, to: w.router.address, amount: 7n, network: w.network },
      { forwardTon: toNano("0.1"), responseDestination: w.relayer.address },
    );
    const r = await w.aw.send(w.relayer.getSender(), { value: toNano("0.3") }, sp.body);
    expect(r.transactions).toHaveTransaction({ to: w.router.address, op: 0x7362d09c, success: true });
    expect(await w.balanceOf(w.token, w.alice.address)).toBe(1000n);
    expect(await w.balanceOf(w.token, w.router.address)).toBe(0n);
  });

  it("NULL-R5 / NULL-R6 / NULL-R8: a bounce or an outcome naming nothing the router holds succeeds and moves nothing", async () => {
    const w = await world();
    const stranger = await w.bc.treasury("stranger");
    const t = encode("JettonTransfer", {
      queryId: 12345n,
      amount: 1n,
      destination: stranger.address,
      responseDestination: null,
      customPayload: null,
      forwardTonAmount: 0n,
      forwardPayload: beginCell().storeBit(false).asSlice(),
    });
    const send = (body: Cell, b: boolean) =>
      w.bc.sendMessage(
        internal({
          from: stranger.address,
          to: w.router.address,
          value: toNano("0.05"),
          bounce: false,
          bounced: b,
          body,
        }),
      );
    for (const r of [
      await send(bounced(t), true), // R5: no settlement with that queryId
      await send(bounced(encode("RelayProbe", { queryId: 1n })), true), // R6: not a payer wallet in flight
      await send(encode("RelayOutcome", { from: w.alice.address, ref: 1n, ok: true }), false), // R8: no such escrow
    ])
      expect(r.transactions).toHaveTransaction({ to: w.router.address, success: true, outMessagesCount: 0 });
  });

  it("NULL-R7 / NULL-R10: an in-flight mark without its escrow, and an escrow without its mark (states no message can make)", async () => {
    const w = await world();
    const pw = await w.walletOf(w.token, w.alice.address);
    const ref = 5n;
    const busy = Dictionary.empty(Dictionary.Keys.Address(), Dictionary.Values.BigUint(256));
    busy.set(pw.address, key(w.alice.address, ref));
    const r7 = w.bc.openContract(ScaasRelayFee.fromData(routerData({ busy })));
    await r7.send(w.admin.getSender(), { value: toNano("1") }, null);
    const b = await w.bc.sendMessage(
      internal({
        from: pw.address,
        to: r7.address,
        value: toNano("0.05"),
        bounce: false,
        bounced: true,
        body: bounced(encode("RelayProbe", { queryId: 1n })),
      }),
    );
    expect(b.transactions).toHaveTransaction({ to: r7.address, success: true });
    const escrows = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Cell());
    escrows.set(
      key(w.alice.address, ref),
      escrowCell({
        from: w.alice.address,
        ref,
        target: w.cw.address,
        call: new Cell(),
        salt: 0n,
        master: w.token.address,
        relayer: w.relayer.address,
        amount: 0n,
        deadline: BigInt(w.bc.now!),
        stage: 0n,
        callMin: 0n,
      }),
    );
    const r10 = w.bc.openContract(ScaasRelayFee.fromData(routerData({ escrows })));
    await r10.send(w.admin.getSender(), { value: toNano("1") }, null);
    const rr = await r10.send(
      w.relayer.getSender(),
      { value: toNano("0.2") },
      { $$type: "RelayRefund", from: w.alice.address, ref },
    );
    expect(rr.transactions).toHaveTransaction({ to: r10.address, success: true });
    expect(await r10.getGetEscrowState(key(w.alice.address, ref))).toBe(0n);
  });

  it("NULL-E1 / NULL-E2 / NULL-E4: an executor that never started ignores acks, bounces and excesses", async () => {
    const w = await world();
    const salt = randomU256();
    const exec = await RelayExecutor.fromInit(
      w.router.address,
      w.alice.address,
      salt,
      0n,
      null,
      0n,
      0n,
      false,
      false,
      null,
    );
    const init = exec.init!;
    const stranger = await w.bc.treasury("stranger");
    const ack = encode("RelayAck", { digest: 1n });
    const first = await w.bc.sendMessage(
      internal({
        from: stranger.address,
        to: exec.address,
        value: toNano("0.05"),
        bounce: false,
        stateInit: init,
        body: ack,
      }),
    );
    expect(first.transactions).toHaveTransaction({ to: exec.address, success: true, deploy: true }); // E1
    for (const body of [bounced(encode("RelayProbe", { queryId: 0n })), bounced(ack)]) {
      const r = await w.bc.sendMessage(
        internal({
          from: stranger.address,
          to: exec.address,
          value: toNano("0.05"),
          bounce: false,
          bounced: true,
          body,
        }),
      );
      expect(r.transactions).toHaveTransaction({ to: exec.address, success: true, outMessagesCount: 0 }); // E2
    }
    const ex = await w.bc.sendMessage(
      internal({
        from: stranger.address,
        to: exec.address,
        value: toNano("0.05"),
        bounce: false,
        body: encode("JettonExcesses", { queryId: 0n }),
      }),
    );
    expect(ex.transactions).toHaveTransaction({ to: exec.address, success: true, outMessagesCount: 0 }); // E4
    expect(executorData(w.router.address, w.alice.address, salt).equals(init.data)).toBe(true);
  });
});

describe("strict parsing of the Tolk port (D7)", () => {
  it("a body with bits after its last field is refused, at the root and in a tail cell", async () => {
    const w = await world();
    const sp = () =>
      signedPay(
        w.alice,
        { contract: w.aw.address, to: w.bob.address, amount: 1n, network: w.network },
        { responseDestination: w.relayer.address },
      ).body;
    const send = (c: Cell) => w.raw(w.relayer.address, w.aw.address, c, toNano("0.15"));
    expect((await send(encode("SignedOp", sp()))).transactions).toHaveTransaction({ to: w.aw.address, success: true });
    const root = beginCell().storeSlice(encode("SignedOp", sp()).beginParse()).storeBit(true).endCell();
    expect((await send(root)).transactions).toHaveTransaction({ to: w.aw.address, success: false, exitCode: 9 });
    const p = sp();
    const tail = beginCell()
      .storeUint(0x5b0a1d01, 32)
      .storeRef(p.op)
      .storeRef(p.auth)
      .storeRef(
        beginCell()
          .storeMaybeRef(p.params)
          .storeMaybeRef(p.stateInit)
          .storeAddress(p.responseDestination)
          .storeCoins(p.forwardTon)
          .storeUint(p.matchWith, 256)
          .storeBit(true)
          .endCell(),
      )
      .endCell();
    expect((await send(tail)).transactions).toHaveTransaction({ to: w.aw.address, success: false, exitCode: 9 });
    expect(await w.balanceOf(w.token, w.bob.address)).toBe(1n);
  });
});
