// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
import QtQuick
import QtTest
import Scaas.Ua

// zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's free door through the QML singleton UaWallet (public data, signing
// by handle id). The spend and viewing doors, the payment KEM and Zether handles and the transcript stay on the app's C++
// side (ua-cxx, compiled into this build; its rows are ua-cxx's tests/pool_test.cpp): no handle and no open in QML. Each
// list's count is asserted; each refusal's exact code is read; nothing is produced beside a refusal. UNAUDITED.
TestCase {
    name: "UaPool"

    readonly property string zero32: "0x" + "00".repeat(32)
    property var errs: []

    function init() { errs = [] }
    function cleanup() { verify(errs.length === 0, errs.join("\n")) }

    // JSON with sorted keys: two values compare by their JSON
    function canon(v) {
        if (v === undefined)
            return "null"
        if (Array.isArray(v))
            return "[" + v.map(canon).join(",") + "]"
        if (v !== null && typeof v === "object")
            return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"
        return JSON.stringify(v)
    }
    function eq(got, want, ctx) {
        if (canon(got) !== canon(want))
            errs.push(ctx + ": got " + canon(got) + ", want " + canon(want))
    }
    // an answer: [the error code or "", the value or null]; a number of 16 digits or more kept as its digits (u64 exact)
    function pj(text) {
        if (UaWallet.lastError !== "")
            return [UaWallet.lastError, text === "" ? null : text]
        return ["", JSON.parse(text.replace(/([:\[,])(\d{16,})(?=[,\]}])/g, '$1"$2"'))]
    }
    function call(cmd, body, ids, ua) {
        return pj(UaWallet.poolCall(cmd, JSON.stringify(body), JSON.stringify(ids || []), ua === undefined ? -1 : ua))
    }
    function num(v) { return String(v) }
    function outcome(st) { return st === "" ? "accept" : st.substring(2) }
    function merge(a, b) { return Object.assign({}, a, b) }
    function pick(r, keys) {
        const x = {}
        for (const k of keys)
            x[k] = r[k] === undefined ? null : r[k]
        return x
    }
    function pvec(name) { return vectors.load("../zether-pool/" + name) }
    function purpose(name) { return UaKinds.purposeTag(name) }

    // --- the surface and the door ---

    function test_commands_are_the_facade_list() {
        // surface_is_full: the singleton's list is ua-rs's POOL_COMMANDS, read from its source, not written here
        let src = vectors.text("../../../clients/ua-rs/src/facade/zether_pool/cmd.rs")
        src = src.substring(src.indexOf("pub const POOL_COMMANDS"))
        src = src.substring(0, src.indexOf("\n];"))
        const names = [], re = /\bc\(\s*"([A-Za-z]+)",/g
        for (let m = re.exec(src); m !== null; m = re.exec(src))
            names.push(m[1])
        const [st, list] = pj(UaWallet.poolCommands())
        eq(st, "", "commands")
        eq(list.map(c => c.name), names, "the list")
        eq(names.length, 53, "count")
        for (const c of list)
            if (c.doors === 0 || (c.doors & ~15) !== 0)
                errs.push("doors " + canon(c))
    }

    function test_refusals_at_the_door() {
        eq(call("poolTypeString", {name: "ZetherPoolRagequit"})[0], "", "control")
        for (const k of ["transcript", "key"]) {
            const b = {name: "ZetherPoolRagequit"}
            b[k] = {}
            eq(call("poolTypeString", b), ["UAArgument", null], k)
        }
        let deep = "x"
        for (let i = 0; i < 9; ++i)
            deep = [deep]
        eq(call("poolTypeString", {name: deep})[0], "UAArgument", "deep")
        eq(call("poolTypeString", {name: "a".repeat(1 << 20)})[0], "UAArgument", "big")
        eq(call("poolNoSuchCommand", {})[0], "UAArgument", "unknown")
        eq(call("poolAddress", {version: 1, k: 1})[0], "UAArgument", "a spend command on the free door")
        eq(call("poolOpenDelivery", {})[0], "UAArgument", "an open on the free door")
        eq(pj(UaWallet.poolCall("poolTypeString", "{}", "[999999]", -1))[0], "UAArgument", "an id no handle has")
    }

    // review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code
    // a list nested two objects deep reaches QML from the vectors loader as an object keyed "0", "1", ...: its items
    function items(x) {
        const out = []
        for (let i = 0; x[i] !== undefined; ++i)
            out.push(x[i])
        return out
    }
    function test_asp_rows() {
        const rows = pvec("trees.json").asp.rows
        eq(rows.length, 6, "asp rows")
        for (const r of rows) {
            const body = {list: r.list}
            if (r.label !== undefined)
                body.label = r.label
            const [st, got] = call("poolAspTree", body)
            eq(outcome(st), r.outcome, r.name)
            if (st === "")
                eq([got.root, got.path], [r.root, r.path === null ? null : {position: r.path.position, siblings: items(r.path.siblings)}], r.name)
            else if (got !== null)
                errs.push(r.name + ": an answer beside a refusal")
        }
    }

    // --- delivery.json `sealing`: the payer's checks (the open is the C++ side's) ---

    function test_delivery_rows() {
        const sl = pvec("delivery.json").sealing
        eq(sl.requests.length, 30, "requests")
        for (const r of sl.requests) {
            const [st, got] = call("poolRequestCheck", {request: r.fields, chainUid: r.paying.chainUid, token: r.paying.token})
            eq(outcome(st), r.outcome, r.name)
            if (st === "")
                eq([num(got.kemVersion), got.k, got.aK], [num(r.kemVersion), r.k, r.aK], r.name)
            else if (got !== null)
                errs.push(r.name + ": an answer beside a refusal")
        }
        eq(sl.resends.length, 14, "resends")
        for (const r of sl.resends) {
            const [st, got] = call("poolResendCheck", {resend: r.fields})
            eq(outcome(st), r.outcome, r.name)
            if (st === "")
                eq([num(got.leafIndex), num(got.kemVersion)], [num(r.leafIndex), num(r.kemVersion)], r.name)
            else if (got !== null)
                errs.push(r.name + ": an answer beside a refusal")
        }
        const q = sl.control.request
        const [st, got] = call("poolRequestCheck", {request: q, chainUid: q.chainUid, token: q.token})
        eq([st, got.kemVersion, got.k], ["", 1, 1], "control")
    }

    // --- typed.json (typed_ops.json's exclusion row), through the builders ---

    // typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as zether_pool_typed.rs does
    function w(tag) { return fixture.keccakText(tag) }
    function by(tag, n) {
        let out = ""
        for (let j = 0; out.length < 2 * n; ++j)
            out += fixture.keccakText(tag + "/" + j).substring(2)
        return "0x" + out.substring(0, 2 * n)
    }
    function g1(tag) { return {x0: w(tag + ".x0"), x1: w(tag + ".x1"), y0: w(tag + ".y0"), y1: w(tag + ".y1")} }
    function o() { return {x0: zero32, x1: zero32, y0: zero32, y1: zero32} }
    function scalar(tag) { return fixture.modR(w(tag)) }
    function pok(tag) { return {a: g1(tag + ".a"), zV: scalar(tag + ".zV"), zR0: scalar(tag + ".zR0"), zR1: scalar(tag + ".zR1")} }
    function delivery(populated) {
        if (populated)
            return {kemScheme: 1, kemCt: by("kemCt", 1600), sealedNote: by("sealedNote", 93), creatorMemo: by("memo", 49)}
        return {kemScheme: 0, kemCt: "0x", sealedNote: "0x", creatorMemo: "0x"}
    }
    function link(on) {
        const d = {}
        for (const k of ["cA", "dA", "cCp", "a1", "a2", "a3"])
            d[k] = on ? g1("link." + k) : o()
        for (const k of ["zL", "zT", "zR0", "zR1"])
            d[k] = on ? scalar("link." + k) : "0"
        d.pok = on ? pok("link.pok") : {a: o(), zV: "0", zR0: "0", zR1: "0"}
        return d
    }
    function depositHidden(populated) {
        const tr = {accSeq: 7, sendCounter: 3, validUntilBlock: "1000000", salt: by("t.salt", 16),
            beneficiaryUA: w("t.beneficiaryUA"), decoyFee: "0", yFrom: g1("t.yFrom"), dOut: g1("t.dOut"), cDeb: g1("t.cDeb"),
            legs: [{yTo: g1("hPool"), cOut: g1("t.cOut"), cAud: g1("t.cAud"), dAud: g1("t.dAud")}],
            sealedMemo: by("t.sealedMemo", 77)}
        const sigma = {cCp: g1("sigma.cCp"), a1: g1("sigma.a1"), a2: g1("sigma.a2"), pok: pok("sigma.pok")}
        for (const k of ["zV", "zS", "zR0", "zR1"])
            sigma[k] = scalar("sigma." + k)
        return {depositor: w("depositor"), transfer: tr, leaf: w("leaf"), label: w("label"), delivery: delivery(populated),
            validUntilBlock: 999000, transferProof: by("transferProof", 1312), sigma: sigma, depositProof: by("depositProof", 384)}
    }
    function depositPublic() {
        return {depositor: w("pub.depositor"), denomination: 1000000, rightPair: w("pub.rightPair"), salt: by("pub.salt", 16),
            nonce: 4, delivery: delivery(true), validUntilBlock: 998000}
    }
    function withdraw(leg, on, populated) {
        const x = {leg: leg, recipient: w("w.recipient"), amount: 250000, relayer: w("w.relayer"), fee: 1500, validUntilBlock: 997000}
        for (const k of ["root", "aspRoot", "nullifier", "changeLeaf"])
            x[k] = w("w." + k)
        return {w: x, delivery: delivery(populated), link: link(on), linkOn: on}
    }
    function withdrawHidden(on, populated) {
        const x = {fee: 900, validUntilBlock: 996000}
        for (const k of ["root", "aspRoot", "nullifier", "changeLeaf", "recipient", "wMemo", "relayer"])
            x[k] = w("wh." + k)
        const credit = {cW: g1("c.cW"), dW: g1("c.dW"), cWa: on ? g1("c.cWa") : o(), dWa: on ? g1("c.dWa") : o(), cCpW: g1("c.cCpW")}
        return {w: x, credit: credit, delivery: delivery(populated), link: link(on), linkOn: on}
    }
    function aspRoot() { return {root: w("asp.root"), seq: 12, validUntilBlock: 994000} }
    function row(name) {
        switch (name) {
        case "depositHidden/delivery": return ["poolTypedDepositHidden", depositHidden(true)]
        case "depositHidden/self": return ["poolTypedDepositHidden", depositHidden(false)]
        case "depositPublic": return ["poolTypedDepositPublic", depositPublic()]
        case "withdraw/public/link": return ["poolTypedWithdraw", withdraw(1, true, true)]
        case "withdraw/zether/nolink": return ["poolTypedWithdraw", withdraw(2, false, false)]
        case "withdrawHidden/link": return ["poolTypedWithdrawHidden", withdrawHidden(true, true)]
        case "withdrawHidden/nolink": return ["poolTypedWithdrawHidden", withdrawHidden(false, false)]
        case "ragequit":
            return ["poolTypedRagequit", {label: w("rq.label"), leafIndex: 41, amount: 500000, nullifier: w("rq.nullifier"),
                validUntilBlock: 995000, proof: by("rq.proof", 512)}]
        case "aspRoot": return ["poolTypedAspRoot", aspRoot()]
        }
        throw new Error("no row " + name)
    }
    function typedDom(tv) {
        return {contract: tv.domain.verifyingContract, chainId: tv.domain.chainId, chainUid: tv.domain.salt}
    }
    function typeString(name) {
        const [st, got] = call("poolTypeString", {name: name})
        const ts = st === "" ? got.typeString : ""
        return [st, ts, st === "" ? fixture.keccakText(ts) : ""]
    }

    function test_typed_rows() {
        const tv = pvec("typed.json"), dom = typedDom(tv), zp = purpose("zether-pool")
        eq(tv.structs.length, 10, "structs")
        for (const r of tv.structs)
            eq(typeString(r.name), ["", r.typeString, r.typehash], r.name)
        eq(call("poolTypeString", {name: "UAZetherPoolExclude"}), ["UAArgument", null], "exclude")
        eq(tv.rows.length, 9, "rows")
        for (const r of tv.rows) {
            const [cmd, fields] = row(r.name)
            const [st, x] = call(cmd, {domain: dom, fields: fields})
            eq(st, "", r.name)
            if (r.statementDigest !== undefined) {
                eq(x.statementDigest, r.statementDigest, r.name)
                eq(fixture.digits(x.ctx), num(r.ctx), r.name)
                eq(fixture.digits(x.ctx), fixture.digits(fixture.modR(r.statementDigest)), r.name)
            } else {
                eq([x.statementDigest, x.ctx], [null, null], r.name)
            }
            if (r.signedDigest !== undefined)
                eq([x.signedDigest, x.purpose], [r.signedDigest, zp], r.name)
            else
                eq([x.signedDigest, x.purpose], [null, null], r.name)
            // no caller-supplied hash: a hash field or chainUid among the named fields refused
            for (const k of ["deliveryHash", "sigmaHash", "creditHash", "auditorLinkHash", "transferProofHash",
                             "depositProofHash", "proofHash", "chainUid"]) {
                const f = merge(fields, {})
                f[k] = "0x" + "01".repeat(32)
                eq(call(cmd, {domain: dom, fields: f}), ["UAArgument", null], r.name + " " + k)
            }
        }
        // the exclusion row: an unbound relayer and fee recipient zeroed
        const op = vectors.load("../typed/typed_ops.json").ops.UAZetherPoolExclude
        const dm = op.domains.gov_router, dd = dm.domain
        const body = {router: dd.verifyingContract, chainId: dd.chainId, chainUid: dd.salt, message: op.message}
        const [st, got] = call("poolTypedExclude", body)
        eq([st, got.signedDigest, got.purpose], ["", dm.digest, purpose("metatx")], "exclusion")
        eq(op.message.mode, 0, "mode")
        const m = merge(op.message, {relayer: "0x" + "00".repeat(19) + "aa", feeRecipient: "0x" + "00".repeat(19) + "bb"})
        const [st2, got2] = call("poolTypedExclude", merge(body, {message: m}))
        eq([st2, got2.signedDigest, got2.signed.message.relayer], ["", dm.digest, "0x" + "00".repeat(20)], "unbound")
    }

    function test_custody_rows() {
        const tv = pvec("typed.json"), dom = typedDom(tv), zp = purpose("zether-pool"), c = tv.custody
        const custodyDeposit = (payee, msig, member) => {
            const [st, got] = call("poolTypedCustodyDeposit", {msig: msig, member: member, domain: dom, deposit: depositPublic(), payee: payee})
            eq(st, "", "custody deposit")
            return got
        }
        const m1 = "0x" + "01".repeat(32), m2 = "0x" + "02".repeat(32)
        eq(typeString("ZetherPoolCustody"), ["", c.typeString, c.typehash], "custody")
        const dep = call("poolTypedDepositPublic", {domain: dom, fields: depositPublic()})[1]
        eq(c.rows.length, 6, "custody rows")
        for (const r of c.rows) {
            const m = r.message
            let dg
            if (m.role === 1) {
                eq(dep.signedDigest, r.depositRecord.depositDigest, r.name)
                const x = custodyDeposit(r.depositRecord.payee, m.msig, m.member)
                dg = x.signedDigest
                eq([x.purpose, x.signed.message.recordDigest], [zp, m.recordDigest], r.name)
            } else {
                const [st, got] = call("poolTypedCustody", pick(m, ["msig", "member", "role", "recordDigest"]))
                eq(st, "", r.name)
                dg = got.digest
            }
            eq(dg, r.typedDigest, r.name)
            if (r.uaMessage !== undefined)
                eq(UaKinds.uaMessage(r.memberKind, zp, dg), r.uaMessage, r.name)
        }
        eq(call("poolTypedCustodyDeposit", {msig: m1, member: m2, domain: dom, deposit: aspRoot(), payee: null}),
           ["UAArgument", null], "not a deposit")
        const rec = c.depositRecord
        eq(typeString("ZetherPoolCustodyDeposit"), ["", rec.typeString, rec.typehash], "deposit record")
        eq(rec.rows.length, 7, "deposit record rows")
        for (const r of rec.rows) {
            const payee = r.name === "self" ? null : pick(r, ["recipient", "kemVersion", "kemPkHash", "k", "aK"])
            const x = custodyDeposit(payee, m1, m2)
            eq(x.signed.message.recordDigest, r.recordDigest, r.name)
            if (r.recordDigest === r.depositDigest)
                errs.push(r.name + ": the record's digest is the deposit's")
        }
        // the cosigner's check, 25 rows; review E-5: the msig's first structure and its current ones (the row's, none:
        // the first); the members as read (the row's membersRead when it names them) give key data only
        const sc = c.scenario
        eq(c.checks.length, 25, "checks")
        for (const r of c.checks) {
            const members = (r.membersRead || sc.members).map(m => pick(m, ["kind", "id", "keyData"]))
            const att = merge(r.attestation.message, {signature: r.attestation.signature})
            let asked
            if (r.role === 1) {
                asked = {deposit: {digest: r.asked, payee: r.payee}}
            } else if (r.role === 2) {
                asked = {kemRecord: {digest: r.asked}}
            } else {
                let req = null
                for (const k in sc.requests)
                    if (call("poolPaymentRequestRecord", {record: sc.requests[k]})[1].digest === r.asked)
                        req = sc.requests[k]
                const kept = r.kept ? merge(r.kept.message, {signature: r.kept.signature}) : null
                asked = {request: {record: req, kept: kept, registered: r.registeredKemPkHash}}
            }
            const got = call("poolCustodyCheck", {msig: sc.msig, first: sc.first, structures: r.structures || [],
                                                      members: members, asked: asked, attestation: att})
            if (r.outcome === "verified")
                eq(got, ["", {verified: r.member}], r.name)
            else if (r.outcome === "notVerified")
                eq(got, ["", "notVerified"], r.name)
            else
                eq(got, ["UA" + r.outcome, null], r.name)
        }
    }

    // --- the registration call, the class (b) routes, the payment records ---

    function test_registration_calldata_rows() {
        const rc = vectors.load("portable.json").registrationCalldata
        const seen = {}
        for (const r of rc.rows) {
            eq(r.args.attrs.paymentKems.length, r.paymentKemCount, "count")
            const [st, got] = pj(UaWallet.registryCalldata(JSON.stringify(r.args)))
            eq([st, got.calldata, got.calldata.substring(0, 10)], ["", r.calldata, r.selector], r.entry + r.paymentKemCount)
            seen[r.entry + "/" + r.paymentKemCount] = true
        }
        eq(Object.keys(seen).length, 18, "six entries x 0, 1, 2")
        eq(fixture.keccakText(rc.uaRegistered.signature), rc.uaRegistered.topic0, "topic0")
        const a0 = rc.rows[0].args
        eq(pj(UaWallet.registryCalldata(JSON.stringify(merge(a0, {entry: "setKemKey"}))))[0], "UAArgument", "another entry")
        eq(pj(UaWallet.registryCalldata(JSON.stringify(merge(a0, {extra: 1}))))[0], "UAArgument", "an extra field")
    }

    function test_class_b_routes_refuse_the_pool_purpose() {
        // the singleton's class (b) routes: signUa and uaSig (key and msig); uaSig's msig route takes no record
        const zp = purpose("zether-pool"), mt = purpose("metatx"), digest = "0x" + "07".repeat(32)
        const k = fixture.key("pq_kat", 0x0108, 0, 0)
        UaWallet.signUa(k, zp, digest)
        eq(UaWallet.lastError, "UAArgument", "sign_ua")
        UaWallet.signUa(k, mt, digest)
        eq(UaWallet.lastError, "", "sign_ua control")
        UaWallet.uaSig(JSON.stringify({purpose: zp, digest: digest, key: 0}), JSON.stringify([k]))
        eq(UaWallet.lastError, "UAArgument", "uasig key")
        UaWallet.uaSig(JSON.stringify({purpose: mt, digest: digest, key: 0}), JSON.stringify([k]))
        eq(UaWallet.lastError, "", "uasig key control")
        const r = vectors.load("sign.json").msig.find(x => x.refused === undefined)
        const ids = []
        const pos = x => { ids.push(fixture.key(x.key.mnemonic, x.key.kind, x.key.account, x.key.index)); return ids.length - 1 }
        const slots = r.slots.map(s => s.members !== undefined
            ? {index: s.index, members: s.members.map(x => ({index: x.index, key: pos(x)}))}
            : {index: s.index, key: pos(s)})
        const m = {keyData: r.keyData, slots: slots}
        if (r.inner !== undefined)
            m.inner = r.inner
        UaWallet.uaSig(JSON.stringify({purpose: zp, digest: r.digest, msig: m}), JSON.stringify(ids))
        eq(UaWallet.lastError, "UAArgument", "uasig msig")
        UaWallet.uaSig(JSON.stringify({purpose: r.purposeTag, digest: r.digest, msig: m}), JSON.stringify(ids))
        eq(UaWallet.lastError, "", "uasig msig control")
    }

    function test_payment_rows() {
        const p = vectors.load("payment_request.json")
        eq([p.rows.length, p.kemRecords.length], [4, 2], "counts")
        for (const r of p.rows) {
            const [st, got] = call("poolPaymentRequestRecord", {record: r.record})
            eq([st, got.hash, got.digest], ["", r.hashStruct, r.digest], "request record")
        }
        for (const r of p.kemRecords) {
            const rec = merge(r.record, {kemPkHash: fixture.keccakHex(r.record.kemPk)})
            const [st, got] = call("poolPaymentKemRecord", {record: rec})
            eq([st, got.digest], ["", r.digest], "KEM record")
        }
        const s = vectors.load("payment_request_state.json"), d = pvec("derivations.json")
        const aK = d.seeds[0].versions[0].addresses[0].a
        const pk = d.paymentKem[0].versions
        const hashes = [fixture.keccakHex(pk[0].kemPk), fixture.keccakHex(pk[1].kemPk)]
        eq(s.rows.length, 19, "published rows")
        for (const r of s.rows) {
            const body = merge(pick(r, ["words", "code", "payee", "seq", "agreed"]), {chainUid: s.chainUid, token: s.token})
            const [st, got] = call("poolPublishedRequestCheck", body)
            eq(st === "" ? "built" : st.substring(2), r.outcome, r.name)
            if (st === "")
                eq(got, {recipient: r.payee, kemVersion: 1, kemPkHash: hashes[r.name.endsWith("/B-record") ? 1 : 0], k: 1, aK: aK}, r.name)
            else if (got !== null)
                errs.push(r.name + ": an answer beside a refusal")
        }
    }

    // --- the proving keys: the C++ side's transcript load, then the free door's key digests and ragequit verifier ---

    function test_release_keys_and_proofs() {
        // the refusals first, before any load in this process
        eq(fixture.poolKeysLoad("changed"), "UAPoolTranscript", "changed")
        eq(fixture.poolKeysLoad("long"), "UAPoolTranscript", "long")
        eq(call("poolKeyDigest", {circuitId: 16}), ["UAArgument", null], "no keys loaded: refused, nothing produced")
        eq(fixture.poolKeysLoad("release"), "", "release")
        eq(fixture.poolKeysLoad("release"), "", "a second load")
        let n = 0
        for (const r of pvec("keys-release.json")) {
            const [st, got] = call("poolKeyDigest", {circuitId: r.circuitId})
            if (st === "") {
                eq(got.digest, r.digest, "key " + r.circuitId)
                ++n
            }
        }
        verify(n > 0, "no key digest")
        const pr = pvec("proofs-release.json").rows
        const verifyRq = (c, r) => call("poolVerifyRagequit", {circuitId: c, public: "0x" + r.public.map(x => x.substring(2)).join(""), proof: r.proof})
        for (const c of [16, 17])
            eq([pr[c].circuitId].concat(verifyRq(c, pr[c])), [c, "", {verified: true}], "circuit " + c)
        eq(pr[0].circuitId, 0, "withdraw row")
        eq(verifyRq(0, pr[0])[0], "UAPoolCircuit", "own circuit")
        eq(verifyRq(16, pr[0])[0], "UAPoolProof", "as a ragequit")
        for (const c of [15, 18, 19, 20])
            eq(verifyRq(c, pr[0])[0], "UAPoolCircuit", "circuit " + c)
    }
}
