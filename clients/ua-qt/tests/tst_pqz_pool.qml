// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
import QtQuick
import QtTest
import Scaas.Ua

// pqz-pool L3 Task 23 (PQP-0115, PQP-0119): the PQZ pool's free door through the QML singleton UaWallet (public data, signing by
// handle id). The spend and viewing doors and their rows are the C++ side's (ua-cxx's tests/pqz_pool_rows.hpp, tst_pool_cxx).
// Each list's count is asserted; each refusal's exact code is read; nothing is produced beside a refusal. UNAUDITED.
TestCase {
    name: "UaPqzPool"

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
    // a file by its text: a number of 16 digits or more kept as its digits (u64 exact)
    function rows(name) {
        const text = vectors.text("../pqz-pool/n2304-kmax4096/" + name)
        return JSON.parse(text.replace(/([:\[,]\s*)(\d{16,})(?=\s*[,\]}])/g, '$1"$2"'))
    }
    // [the outcome (accept, or the error's code), the answer or null]
    function call(cmd, body, ids) {
        const text = UaWallet.pqzPoolCall(cmd, JSON.stringify(body), JSON.stringify(ids || []), -1)
        if (UaWallet.lastError !== "")
            return [UaWallet.lastError.substring(2), text === "" ? null : text]
        return ["accept", JSON.parse(text)]
    }
    function want(r) { return r.error === undefined ? "accept" : r.error }

    function test_surface_is_full() {
        let src = vectors.text("../../../clients/ua-rs/src/facade/pqz_pool/cmd.rs")
        src = src.substring(src.indexOf("pub const PQZ_POOL_COMMANDS"))
        src = src.substring(0, src.indexOf("\n];"))
        const names = [], re = /\bc\(\s*"([A-Za-z]+)",/g
        for (let m = re.exec(src); m !== null; m = re.exec(src))
            names.push(m[1])
        eq(JSON.parse(UaWallet.pqzPoolCommands()).map(c => c.name), names, "the list")
        eq(names.length, 58, "count")
    }

    function test_refusals_at_the_door() {
        const f = rows("entries-fixture.json")
        const token = {chainUid: f.chainUid, token: f.tokens[0].address, set: "n2304-kmax4096",
                       hashMatrix: f.tokens[0].poolConfig.hashMatrix, poolPsid: f.tokens[0].poolPsid}
        eq(call("poolLabel", {token: token, depositNo: 7})[0], "accept", "control")
        for (const k of ["seed", "ask", "nk", "rho", "note"]) {
            const b = {token: token, depositNo: 7}
            b[k] = "0x01"
            eq(call("poolLabel", b), ["Argument", null], k)
        }
        eq(call("poolAddress", {token: token, version: 1, k: 1}), ["Argument", null], "a pool handle's command on the free door")
        eq(call("poolNoSuchCommand", {}), ["Argument", null], "unknown")
        eq(call("poolLabel", {token: token, depositNo: 7}, [999999]), ["Argument", null], "an id no handle has")
    }

    function test_typed_rows() {
        const s = rows("typed-signer.json")
        let n = 0
        for (const r of rows("typed.json").signed.concat(rows("auth.json").signed, s.poolSigned)) {
            const q = {struct: r.struct, domain: r.domain, message: r.message === undefined ? r.value : r.message}
            const [st, o] = call("poolTypedData", q)
            eq([st, o && o.digest], ["accept", r.digest], r.struct)
            n++
        }
        eq(n, 8, "typed rows")
        const ty = rows("typed.json"), th = {}
        for (const r of ty.typehashes)
            th[r.name] = r.typehash
        let built = 0, tax = 0
        for (const r of ty.ctx) {
            const [st, o] = call("poolTypedData", {struct: r.struct, domain: ty.signed[0].domain, message: r.value})
            // the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
            if (r.struct === "PqzPoolPayWithTax")
                tax++
            else
                built++
            eq([st, o && o.structHash, o && o.typehash], ["accept", r.ctx, th[r.struct]], r.struct)
        }
        eq([built, tax >= 10, Object.keys(th).length], [62, true, 12], "ctx rows")
        for (const r of s.custody) {
            const [st, o] = call("poolTypedCustody", r.value)
            eq([st, o && o.digest, o && o.structHash], ["accept", r.digest, r.hashStruct], r.name)
        }
        const role1 = s.custody.filter(r => r.record.deposit)
        for (const r of role1) { // role 1's record over the deposit's digest and its payee, null for a self-deposit
            const c = r.record
            const [st, o] = call("poolTypedCustodyDeposit", {depositDigest: c.digest, payee: c.payee})
            eq([st, o && o.structHash, o && o.typed.message], ["accept", c.deposit.hashStruct, c.deposit.value], r.name)
        }
        eq(role1.length, 8, "role-1 custody rows")
        for (const r of s.verifyRequests) {
            const [st, o] = call("poolTypedVerifyRequest", {domain: r.domain, "class": r["class"], requestId: r.requestId, request: r.request})
            eq([st, o && o.digest], ["accept", r.digest], r.name)
        }
        for (const r of s.verifyWire) {
            const [st, o] = call("poolRequestId", {request: r.request})
            eq([st, o && o.requestId], ["accept", r.requestId], r.name)
        }
        eq([s.custody.length, s.verifyRequests.length, s.verifyWire.length], [14, 9, 18], "counts")
    }

    function test_wire_rows() {
        const q = rows("requests.json")
        for (const r of q.requests) {
            const [st, o] = call("poolRequestRead", {request: r.fields, origin: r.origin})
            eq(st, want(r), r.name)
            eq(o && [o.kemVersion, o.k], st === "accept" ? [String(r.kemVersion), r.k] : null, r.name)
        }
        for (const r of q.resends) {
            const [st, o] = call("poolResendRead", {resend: r.fields})
            eq(st, want(r), r.name)
            eq(o && [o.depositNo, o.leafIndex], st === "accept" ? [String(r.depositNo), r.leafIndex] : null, r.name)
        }
        eq([q.requests.length, q.resends.length], [57, 19], "counts")
    }
}
