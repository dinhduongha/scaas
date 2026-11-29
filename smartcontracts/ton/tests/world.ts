// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A fixed little world for the golden and null-check specs: one token (+ B), its wallets, a DEX with a market, the
// relay-fee router, and builders for legs and relay calls in the frozen layouts.
import { Address, Cell, Dictionary, toNano } from "@ton/core";
import { keyPairFromSeed } from "@ton/crypto";
import { internal } from "@ton/sandbox";
import { setup, signedPay, Subject } from "./fixture";
import { metaOpCell, MetaOpFields, OP, randomU256, subject, tonConnectAuth, tradeParamsCell } from "./helpers";
import { encode } from "./layouts";
import { Mandate, ScaasDex, ScaasJettonWallet, ScaasRelayFee } from "./wrappers";

export const FEE = 25n;
const u256 = (c: Cell) => BigInt("0x" + c.hash().toString("hex"));

export async function world() {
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
  const router = f.bc.openContract(await ScaasRelayFee.fromInit());
  await router.send(f.admin.getSender(), { value: toNano("1") }, null);
  const dex = f.bc.openContract(
    await ScaasDex.fromInit(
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
      await ScaasJettonWallet.fromInit(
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
  const signedCall = (s: Subject, w: Address, response: Address, signer = s) => {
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
  const relayCall = async (payer: Subject, signer = carol, over: Partial<MetaOpFields> = {}) => {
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
        ...over,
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
  /// A signed trade leg of `who` from its wallet into the DEX.
  const leg = (
    who: Subject,
    wallet: Address,
    tin: Address,
    tout: Address,
    amount: bigint,
    o: { matchWith?: bigint; lane?: bigint } = {},
  ) => {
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
        to: dex.address,
        amount,
        network: f.network,
        op: OP.trade,
        extra: u256(params),
        lane: o.lane ?? randomU256(),
        validUntil: f.bc.now! + 600,
      },
      { params, matchWith: o.matchWith ?? 0n, forwardTon: toNano("0.2"), responseDestination: f.relayer.address },
    );
  };
  /// A deployed Mandate of alice's for the token, with a delegate key of seed 0x44.
  const mandate = async (payees = Dictionary.empty(Dictionary.Keys.Address(), Dictionary.Values.Bool())) => {
    const dk = keyPairFromSeed(Buffer.alloc(32, 0x44));
    const m = f.bc.openContract(
      await Mandate.fromInit(
        alice.address,
        token.address,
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
            expiresAt: BigInt(f.bc.now! + 86400),
          },
          ownerPubkey: 1n,
          delegatePubkey: BigInt("0x" + dk.publicKey.toString("hex")),
        },
        payees,
        Dictionary.empty(),
        Dictionary.empty(),
        0n,
        Dictionary.empty(),
      ),
    );
    await m.send(f.admin.getSender(), { value: toNano("0.1") }, null);
    return m;
  };
  const raw = (from: Address, to: Address, body: Cell, value = toNano("0.3")) =>
    f.bc.sendMessage(internal({ from, to, value, body }));
  return {
    ...f,
    token,
    B,
    alice,
    bob,
    carol,
    mallory,
    aw,
    cw,
    router,
    dex,
    walletInit,
    signedCall,
    relayCall,
    leg,
    mandate,
    raw,
  };
}
