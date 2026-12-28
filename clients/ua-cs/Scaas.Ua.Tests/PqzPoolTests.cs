// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// pqz-pool L3 Task 23 (PQP-0115, PQP-0119, RFP-0004): the PQZ pool's rows through Scaas.Ua's binding, on PoolTests' helpers.
// Every row of a list is read, its count asserted and its outcome compared by code; a refusal gives nothing. Rows that need a
// secret or fixed randomness go through ua-c's test-only library; a missing one is a failure, never a skip. UNAUDITED.
using System.Buffers.Binary;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace Scaas.Ua.Tests;

public partial class PoolTests
{
    const string PqzSet = "n2304-kmax4096";
    static readonly string PqzChain = "0x" + string.Concat(Enumerable.Repeat("07", 32));

    // refused by a length or by the anchor the pages give, before the KEM key is used
    static readonly HashSet<string> BeforeTheKey = ["kemCt/short", "kemCt/long", "sealedNote/short", "sealedNote/long",
        "anchor/word-q", "anchor/not-given", "anchor/leaf-not-given"];

    static JsonNode QV(string name) => Vec($"smartcontracts/vectors/pqz-pool/{PqzSet}/{name}");
    static JsonNode ViewKeys() => Vec("smartcontracts/vectors/pqz-pool/viewkeys.json");
    static string Want(JsonNode? r) => Has(r, "error") ? S(r!["error"]) : "accept";
    static JsonNode? Message(JsonNode r) => r["message"] ?? r["value"];
    static JsonObject O(params (string, JsonNode?)[] kv)
    {
        var o = new JsonObject();
        foreach (var (k, v) in kv) o[k] = C(v);
        return o;
    }

    /// <summary>A binding call's outcome (accept, else the code) and its answer.</summary>
    static (string St, JsonNode? R) Got(Func<string> f) { var (st, r) = Pj(f); return (Outcome(st), r); }
    static (string St, JsonNode? R) Q(string cmd, JsonNode body) => Got(() => PqzPool.Call(cmd, Js(body)));
    static JsonNode Ok(string ctx, (string St, JsonNode? R) x)
    {
        Assert.True(x.St == "accept", $"{ctx}: {x.St}");
        return x.R!;
    }
    static JsonNode QOk(string cmd, JsonNode body) => Ok(cmd, Q(cmd, body));

    static JsonObject PqzToken(params (string, JsonNode?)[] x) => Merge(O(("chainUid", PqzChain), ("token", "0x" + string.Concat(Enumerable.Repeat("11", 20))),
        ("set", PqzSet), ("hashMatrix", 0), ("poolPsid", Rows(QV("entries-fixture.json")["tokens"])[0]!["poolPsid"])), O(x));

    PqzPoolSpend QSpend(JsonNode? ua) => Keep(W("pq_kat").PqzPoolSpend(B(ua)));

    PqzPoolView QView(string name, string chain)
    {
        var v = ViewKeys();
        var r = Rows(v["viewKeys"]).First(r => S(r!["name"]) == name)!;
        var (h, a) = W("pq_kat").PqzPoolViewImport(B(r["bytes"]), Js(O(("ua", v["ua"]), ("chainUid", chain), ("records", v["kemRecords"]), ("readsAgreed", true))));
        Eq(name, JsonNode.Parse(a)!["check"], r["check"]);
        return Keep(h);
    }

    IntPtr _vw;

    /// <summary>A command of the PQZ pool's test door on the test-only library's wallet of pq_kat.</summary>
    (string St, JsonNode? R) QDoor(string cmd, JsonNode body, IntPtr s = default)
    {
        if (_vw == IntPtr.Zero)
        {
            _vw = VWallet("pq_kat");
            Assert.Equal("", Door.Value.Call(default, default, "unlock", "{}", true).Item1);
        }
        var (st, o) = Door.Value.Call(_vw, s, cmd, Js(body), true);
        return (Outcome(st), st == "" ? JsonNode.Parse(o) : null);
    }

    IntPtr QVSpend(JsonNode? ua)
    {
        QDoor("counters", new JsonObject());
        var s = Door.Value.PqzSpend(_vw, B(ua));
        _free.Add(() => Door.Value.FreePqzSpend(s));
        return s;
    }

    // --- the surface and the door ---

    [Fact]
    public void PqzSurfaceIsFull()
    {
        var src = File.ReadAllText(Path.Combine(Root, "clients/ua-rs/src/facade/pqz_pool/cmd.rs"));
        var block = src[src.IndexOf("pub const PQZ_POOL_COMMANDS")..];
        block = block[..block.IndexOf("\n];")];
        var names = Regex.Matches(block, @"\bc\(\s*""([A-Za-z]+)"",").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(names, Rows(JsonNode.Parse(PqzPool.Commands())).Select(c => S(c!["name"])).ToList());
        Assert.Equal(58, names.Count);
    }

    [Fact]
    public void PqzDoorRefusals()
    {
        var body = O(("token", PqzToken()), ("depositNo", 7));
        QOk("poolLabel", body);
        foreach (var k in new[] { "seed", "ask", "nk", "rho", "note" })
        {
            Assert.Equal("Argument", Q("poolLabel", Merge(body, O((k, "0x01")))).St);
            Assert.Equal("Argument", Q("poolLabel", Merge(body, O(("token", PqzToken((k, "0x01")))))).St);
        }
        // a viewing handle has no proving, signing or link command; its control: the address both handles answer
        var (view, spend) = (QView("full/default", PqzChain), QSpend(QV("delivery.json")["payee"]));
        foreach (var c in new[] { "poolWithdraw", "poolLink", "poolDepositPublic", "poolRagequit" })
            Assert.Equal("Argument", Got(() => view.Call(c, "{}")).St);
        var at = Js(O(("token", PqzToken()), ("version", 1), ("k", 1)));
        Assert.Equal(spend.Call("poolAddress", at), view.Call("poolAddress", at));
        // a key handle a command does not take
        var key = Keep(W("pq_kat").PqzKey(0, 0));
        Assert.Equal("Argument", Got(() => PqzPool.Call("poolLabel", Js(body), new PqzPoolHandles(PqzKey: key))).St);
    }

    [Fact]
    public void PqzPoolPurposesRefusedOnTheDigestDoor()
    {
        var s = QV("typed-signer.json");
        JsonNode Shown(JsonNode r) => QOk("poolTypedData", O(("struct", r["struct"]), ("domain", r["domain"]), ("message", Message(r))));
        var shown = Shown(Rows(s["poolSigned"])[0]!);
        var k = Keep(W("pq_kat").UAKey(0x0108, 0, 0));
        foreach (var tag in new[] { shown["purpose"], Rows(s["verifyRequests"])[0]!["purposeTag"] })
            Assert.Equal("UAPurposeUnknown", Code(() => k.SignUA(B(tag), B(shown["digest"]))));
        var meta = Shown(Rows(QV("typed.json")["signed"])[0]!);
        Assert.Equal("", Code(() => k.SignUA(B(meta["purpose"]), B(meta["digest"])))); // the control
    }

    // --- the typed rows ---

    [Fact]
    public void PqzTypedRows()
    {
        var s = QV("typed-signer.json");
        int n = 0, signs = 0;
        foreach (var r in Rows(QV("typed.json")["signed"]).Concat(Rows(QV("auth.json")["signed"])).Concat(Rows(s["poolSigned"])))
        {
            var q = O(("struct", r!["struct"]), ("domain", r["domain"]), ("message", Message(r)));
            Eq(S(r["struct"]), QOk("poolTypedData", q)["digest"], r["digest"]);
            foreach (var x in Has(r, "signs") ? Rows(r["signs"]) : [])
            {
                var o = QOk("poolTypedData", Merge(q, O(("kind", x!["kind"]))));
                Eq(S(r["struct"]), A(o["message"], o["purpose"]), A(x["message"], r["purposeTag"]));
                signs++;
            }
            n++;
        }
        Assert.Equal((8, 6), (n, signs));
        var ty = QV("typed.json");
        var th = Rows(ty["typehashes"]).ToDictionary(r => S(r!["name"]), r => r!["typehash"]);
        int built = 0, tax = 0;
        foreach (var r in Rows(ty["ctx"]))
        {
            var q = O(("struct", r!["struct"]), ("domain", ty["signed"]![0]!["domain"]), ("message", r["value"]));
            // the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
            if (S(r["struct"]) == "PqzPoolPayWithTax")
                tax++;
            else
                built++;
            var o = QOk("poolTypedData", q);
            Eq(S(r["struct"]), A(o["structHash"], o["typehash"]), A(r["ctx"], th[S(r["struct"])]));
        }
        Assert.Equal((62, true, 12), (built, tax >= 10, th.Count));
        foreach (var r in Rows(s["custody"]))
        {
            var o = QOk("poolTypedCustody", r!["value"]!);
            Eq(S(r["name"]), A(o["digest"], o["structHash"]), A(r["digest"], r["hashStruct"]));
        }
        // role 1's record over the deposit's digest and its payee, null for a self-deposit
        var role1 = Rows(s["custody"]).Where(r => r!["record"]!["deposit"] is not null).ToList();
        foreach (var r in role1)
        {
            var c = r!["record"]!;
            var o = QOk("poolTypedCustodyDeposit", O(("depositDigest", c["digest"]), ("payee", c["payee"])));
            Eq(S(r["name"]), A(o["structHash"], o["typed"]!["message"]), A(c["deposit"]!["hashStruct"], c["deposit"]!["value"]));
        }
        Assert.Equal(8, role1.Count);
        var by = Rows(s["verifyRequests"]).ToDictionary(r => S(r!["name"]), r => r!);
        foreach (var r in by.Values)
        {
            Eq(S(r["name"]), QOk("poolRequestId", Pick(r, "request"))["requestId"], r["requestId"]);
            Eq(S(r["name"]), QOk("poolTypedVerifyRequest", Pick(r, "domain", "class", "requestId", "request"))["digest"], r["digest"]);
        }
        foreach (var r in Rows(s["verifyRefusals"]))
        {
            var (st, o) = Q("poolTypedVerifyRequest", Merge(Pick(by[S(r!["of"])], "domain", "request"), Pick(r, "class", "requestId")));
            Eq(S(r["name"]), A(st, o?["digest"]), A(Want(r), r["digest"]));
        }
        foreach (var r in Rows(s["verifyIds"]))
        {
            var q = Merge(by[S(r!["of"])]["request"]!, O((S(r["field"]), r["value"])));
            Eq(S(r["field"]), QOk("poolRequestId", O(("request", q)))["requestId"], r["requestId"]);
        }
        foreach (var r in Rows(s["verifyWire"]))
            Eq(S(r!["name"]), QOk("poolRequestId", Pick(r, "request"))["requestId"], r["requestId"]);
        Assert.Equal((14, 9, 3, 11, 18), (Rows(s["custody"]).Count, by.Count, Rows(s["verifyRefusals"]).Count, Rows(s["verifyIds"]).Count, Rows(s["verifyWire"]).Count));
    }

    [Fact]
    public void PqzTypedOpsAndPaymentRows()
    {
        var ops = Vec("smartcontracts/vectors/typed/typed_ops.json")["ops"]!;
        void Same3(JsonNode o, JsonNode d, JsonNode r) =>
            Eq(S(o["struct"] ?? "typed"), A(o["digest"], o["structHash"], o["typehash"]), A(d["digest"], r["structHash"], r["typehash"]));
        var r = ops["UAPqzPoolExclude"]!;
        var d = r["domains"]!["gov_router"]!;
        var dom = d["domain"]!;
        Same3(QOk("poolTypedExclude", O(("router", dom["verifyingContract"]), ("chainId", I(dom["chainId"])), ("chainUid", dom["salt"]), ("message", r["message"]))), d, r);
        r = ops["UAPqzPoolDepositHidden"]!;
        d = r["domains"]!["pqz"]!;
        dom = d["domain"]!;
        Same3(QOk("poolTypedData", O(("struct", "UAPqzPoolDepositHidden"), ("message", r["message"]),
            ("domain", O(("contract", dom["verifyingContract"]), ("chainId", I(dom["chainId"])), ("chainUid", dom["salt"]))))), d, r);
        var p = UV("payment_request.json");
        foreach (var x in Rows(p["rows"]))
        {
            var o = QOk("poolPaymentRequestRecord", Pick(x!, "record"));
            Eq("request record", A(o["hash"], o["digest"]), A(x!["hashStruct"], x["digest"]));
        }
        foreach (var x in Rows(p["kemRecords"])) Eq("KEM record", QOk("poolPaymentKemRecord", Pick(x!, "record"))["digest"], x!["digest"]);
        Assert.Equal((4, 2), (Rows(p["rows"]).Count, Rows(p["kemRecords"]).Count));
    }

    // --- the derivation rows ---

    [Fact]
    public void PqzDerivationRows()
    {
        var (d, s) = (QV("derive.json"), QV("seeds.json"));
        var tokens = Rows(QV("entries-fixture.json")["tokens"]);
        foreach (var r in Rows(d["labels"]))
        {
            var m = S(r!["matrix"]) == "p2" ? 1 : 0;
            var psid = tokens.First(t => I(t!["poolConfig"]!["hashMatrix"]) == m)!["poolPsid"];
            var t = PqzToken(("chainUid", r["chainUid"]), ("token", r["token"]), ("hashMatrix", m), ("poolPsid", psid));
            var e = new byte[64];
            for (var i = 0; i < 8; i++) BinaryPrimitives.WriteUInt64BigEndian(e.AsSpan(8 * i), ulong.Parse(S(r["label"]![i])));
            Eq(Js(r["depositNo"]), QOk("poolLabel", O(("token", t), ("depositNo", r["depositNo"])))["label"], Hx(e));
        }
        Assert.Equal(6, Rows(d["labels"]).Count);
        var n = 0;
        foreach (var u in Rows(s["ua"]))
        {
            foreach (var r in Rows(u!["lines"]))
            {
                Eq(S(r!["line"]), Ok("line", QDoor("line", O(("set", PqzSet), ("ua", u["ua"]), ("row", r))))["out"], r["out"]);
                n++;
            }
            var v = Rows(u["kem"]!["versions"]);
            var o = Ok("paymentKem", QDoor("paymentKem", O(("ua", u["ua"]), ("versions", A(v.Select(k => k!["version"]).ToArray())))));
            Eq("payment KEM", A(o["root"], o["seeds"]), A(u["kem"]!["root"], A(v.Select(k => k!["seed"]).ToArray())));
        }
        Assert.Equal(48, n);
        n = 0;
        foreach (var x in Rows(s["chainNotes"])) // a note's key chain: ak, o and the payee's a_k
            foreach (var (d_k, a_k) in Rows(x!["d_k"]).Zip(Rows(x["a_k"])))
            {
                var o = Ok("chain", QDoor("chain", O(("set", PqzSet), ("matrix", x["matrix"]), ("ask", x["ask"]), ("nk", x["nk"]), ("d", d_k))));
                Eq(S(x["matrix"]), A(o["ak"], o["o"], o["a"]), A(x["ak"], x["o"], a_k));
                n++;
            }
        Assert.Equal(4, n);
    }

    [Fact]
    public void PqzViewKeyRows()
    {
        var v = ViewKeys();
        foreach (var r in Rows(v["viewKeyMalformed"]))
        {
            PqzPoolView? h = null;
            var body = Js(O(("ua", r!["ua"]), ("chainUid", PqzChain), ("records", v["kemRecords"]), ("readsAgreed", true)));
            var st = Outcome(Code(() => h = Keep(W("pq_kat").PqzPoolViewImport(B(r["bytes"]), body).View)));
            Assert.True(st == Want(r) && (h is not null) == (st == "accept"), $"{S(r["name"])}: {st}, want {Want(r)}");
        }
        var s = QSpend(v["ua"]);
        foreach (var r in Rows(v["viewKeys"]))
        {
            var body = Pick(r!, new[] { "tier", "dedications", "version", "knownVersions" }.Where(k => Has(r, k)).ToArray());
            var terms = Ok(S(r!["name"]), Got(() => s.Call("poolViewKeyExport", Js(body)))).AsObject();
            Assert.Single(terms);
            Eq(S(r["name"]), terms["terms"]!["check"], r["check"]);
            Assert.Equal("UAArgument", Code(() => s.ViewKeyExport(Js(body)))); // unconfirmed
            Assert.Equal(S(r["bytes"]), Hx(s.ViewKeyExport(Js(Merge(body, O(("confirmed", terms["terms"])))))));
            var other = Merge(terms["terms"]!, O(("publishStep", "another line")));
            Assert.Equal("UAPolicyRefused", Code(() => s.ViewKeyExport(Js(Merge(body, O(("confirmed", other)))))));
        }
        Assert.Equal((32, 6), (Rows(v["viewKeyMalformed"]).Count, Rows(v["viewKeys"]).Count));
    }

    // --- the delivery rows ---

    [Fact]
    public void PqzWireRows()
    {
        var q = QV("requests.json");
        foreach (var r in Rows(q["requests"]))
        {
            var (st, o) = Q("poolRequestRead", O(("request", r!["fields"]), ("origin", r["origin"])));
            Same(S(r["name"]), st, Want(r));
            if (o is not null) Eq(S(r["name"]), A(o["kemVersion"], o["k"]), A(Num(r["kemVersion"]), r["k"]));
        }
        foreach (var r in Rows(q["resends"]))
        {
            var (st, o) = Q("poolResendRead", O(("resend", r!["fields"])));
            Same(S(r["name"]), st, Want(r));
            if (o is not null) Eq(S(r["name"]), A(o["depositNo"], o["leafIndex"]), A(Num(r["depositNo"]), r["leafIndex"]));
        }
        Assert.Equal((57, 19), (Rows(q["requests"]).Count, Rows(q["resends"]).Count));
    }

    /// <summary>The registry's storage words of payment KEM family 2: each outcome; a built request is the payee's own, at the
    /// record's k and aK (requests.json's published rows at the set the generator read, each below every set's q).</summary>
    [Fact]
    public void PqzPublishedRequestRows()
    {
        var s = Vec("smartcontracts/vectors/ua/payment_request_state_family2.json");
        var ak = Rows(Vec("smartcontracts/vectors/pqz-pool/n2048-kmax1024/requests.json")["requests"])
            .ToDictionary(r => S(r!["name"]), r => r!["fields"]!["aK"]);
        var token = PqzToken(("chainUid", s["chainUid"]), ("token", s["token"]));
        foreach (var r in Rows(s["rows"]))
        {
            var (st, o) = Q("poolPublishedRequest", O(("token", token), ("words", r!["words"]), ("code", r["code"]),
                ("payee", r["payee"]), ("seq", r["seq"]), ("agreed", r["agreed"])));
            Same(S(r["name"]), st == "accept" ? "built" : st, r["outcome"]);
            if (o is null) continue;
            var (q, top) = (o["request"]!, S(r["name"]) == "secp256k1/k-max");
            Eq(S(r["name"]), A(q["recipient"], q["kemVersion"], q["k"], q["aK"]), A(r["payee"], "0x0000000000000001",
                top ? "0xffffffff" : "0x00000001", ak[top ? "published/k-max" : "published/genuine"]));
        }
        Assert.Equal(25, Rows(s["rows"]).Count);
    }

    /// <summary>An ASP's list on both hash instances: the root and the followed path, or the refusal.</summary>
    [Fact]
    public void PqzAspRows()
    {
        var d = QV("trees.json");
        var tokens = Rows(QV("entries-fixture.json")["tokens"]);
        static JsonNode Elem(JsonNode? v)
        {
            var e = new byte[64];
            for (var i = 0; i < 8; i++) BinaryPrimitives.WriteUInt64BigEndian(e.AsSpan(8 * i), ulong.Parse(S(v![i])));
            return Hx(e);
        }
        foreach (var r in Rows(d["asp"]))
        {
            var m = S(r!["matrix"]) == "p2" ? 1 : 0;
            var psid = tokens.First(t => I(t!["poolConfig"]!["hashMatrix"]) == m)!["poolPsid"];
            var body = O(("token", PqzToken(("chainUid", d["chainUid"]), ("token", d["token"]), ("hashMatrix", m), ("poolPsid", psid))),
                ("list", A(Rows(r["list"]).Select(x => (JsonNode?)O(("position", x!["position"]), ("label", Elem(x["label"])))).ToArray())));
            JsonNode? path = null;
            if (Has(r, "path"))
            {
                var p = r["path"]!;
                path = O(("index", p["index"]), ("leaf", Elem(p["leaf"])), ("siblings", A(Rows(p["siblings"]).Select(x => (JsonNode?)Elem(x)).ToArray())));
                body["follow"] = O(("index", p["index"]));
            }
            var (st, o) = Q("poolAspTree", body);
            Same(S(r["name"]), st, Want(r));
            if (o is not null) Eq(S(r["name"]), A(o["root"], o["path"]), A(Elem(r["root"]), path));
        }
        Assert.Equal(12, Rows(d["asp"]).Count);
    }

    [Fact]
    public void PqzDeliveryRows()
    {
        var d = QV("delivery.json");
        var (payee, payer) = (QVSpend(d["payee"]), QVSpend(d["payer"]));
        int Uses() => I(QDoor("counters", new JsonObject()).R!["kemUses"]);
        string[] sealedParts = ["kemCt", "sealedNote", "creatorMemo"];
        foreach (var r in Rows(d["deliveries"]))
        {
            var before = Uses();
            var (st, o) = QDoor("open", O(("row", r)), payee);
            Same(S(r!["name"]), st, Want(r));
            Assert.True(Uses() - before == (BeforeTheKey.Contains(S(r["name"])) ? 0 : 1), $"{S(r["name"])}: key uses");
            if (o is null) continue;
            Eq(S(r["name"]), A(o["v"], o["k"]), A(r["opened"]!["v"], r["opened"]!["k"]));
            Eq(S(r["name"]), Pick(Ok("seal", QDoor("seal", O(("row", r)), payer)), sealedParts), Pick(r, sealedParts));
        }
        foreach (var r in Rows(d["memos"]))
        {
            var (st, o) = QDoor("memoOpen", O(("row", r)), payer);
            Same(S(r!["name"]), st, Want(r));
            if (o is not null) Eq(S(r["name"]), o["a"], r["opened"]!["a"]);
        }
        Assert.Equal((20, 13), (Rows(d["deliveries"]).Count, Rows(d["memos"]).Count));
    }

    // --- one proving and one reading call, on a token of entries.json ---

    /// <summary>entries-fixture.json, its first mds token, and the fields the test door makes that token's bodies from.</summary>
    static (JsonNode Fx, JsonNode T, JsonObject Q) EntriesBodies()
    {
        var fx = QV("entries-fixture.json");
        var t = Rows(fx["tokens"]).First(t => I(t!["poolConfig"]!["hashMatrix"]) == 0)!;
        return (fx, t, O(("token", PqzToken(("chainUid", fx["chainUid"]), ("token", t["address"]), ("poolPsid", t["poolPsid"]))),
            ("domain", O(("contract", t["address"]), ("chainId", fx["chainId"]), ("chainUid", fx["chainUid"]))), ("denomination", 1_000_000)));
    }

    /// <summary>Each key handle accepted in its slot, refused in the others on the same body; the auditor's key is its scope's own.</summary>
    [Fact]
    public void PqzKeyHandlesInTheirSlots()
    {
        var (fx, t, q) = EntriesBodies();
        var ua = QV("delivery.json")["payee"];
        var body = Ok("keyed", QDoor("keyed", Merge(q, O(("ua", ua))), QVSpend(ua)));
        var auditor = Keep(W("pq_kat").PqzScopedKey(0, 0, B(ua), 0x0130, B(fx["chainUid"]), B(t["address"]), 2));
        Assert.Equal(S(body["pk"]), "0x" + Convert.ToHexString(auditor.PublicKey()).ToLowerInvariant());
        // MOK-0014: an msig's key is held, never derived
        Assert.Equal("UAArgument", Code(() => W("pq_kat").PqzScopedKey(0, 0, B(ua), 0x0120, B(fx["chainUid"]), B(t["address"]), 2)));
        var signer = Keep(W("pq_kat").UAKey(0x0131, 0, 0));
        PqzPoolHandles?[] hs = [new(Signers: [signer]), new(AuditorKey: auditor), new(PqzKey: Keep(W("pq_kat").PqzKey(0, 0))), new(UAKey: signer), null];
        foreach (var (cmd, field, own) in new[] { ("poolSignAspRoot", "signAspRoot", 0), ("poolLinkRead", "linkRead", 1) })
            for (var i = 0; i < hs.Length; i++)
            {
                var h = hs[i];
                var (st, o) = Got(() => PqzPool.Call(cmd, Js(body[field]), h));
                Assert.Equal((cmd, i, i == own ? "accept" : "Argument"), (cmd, i, st));
                if (i == 1 && own == 1) Assert.Equal("7", Num(o!["depositNo"]));
            }
    }

    [Fact]
    public void PqzProvesAndReads()
    {
        var (fx, _, q) = EntriesBodies();
        var ua = QV("delivery.json")["payee"];
        var body = Ok("bodies", QDoor("bodies", q, QVSpend(ua)));
        var (s, view) = (QSpend(ua), QView("full/default", S(fx["chainUid"])));
        var o = Ok("withdraw", Got(() => s.Call("poolWithdraw", Js(body["withdraw"]))));
        Assert.Equal("400", Num(o["op"]!["amount"]));
        Assert.True(S(o["proof"]).Length > 1_000);
        Assert.Equal("Argument", Got(() => view.Call("poolWithdraw", Js(body["withdraw"]))).St);
        foreach (var call in new Func<string, string, PqzPoolHandles?, string>[] { s.Call, view.Call })
        {
            var line = Ok("recover", Got(() => call("poolRecover", Js(body["recover"]), null)))["lines"]![0]!;
            Eq("the note", A(line["end"], line["notes"]![0]!["v"]), A("live", "1000000"));
        }
        var other = QView("full/default", PqzChain);
        Assert.Equal("Argument", Got(() => other.Call("poolRecover", Js(body["recover"]))).St);
    }
}
