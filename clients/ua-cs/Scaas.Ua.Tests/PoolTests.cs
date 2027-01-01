// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's command doors through Scaas.Ua's binding. The rows whose expected value
// is a public output go through the product library; the rows that need fixed randomness, the test string or a secret's value
// go through ua-c's test-only library (controller call 25d: clients/ua-c/target/vectors/debug, or SCAAS_UA_C_VECTORS_LIB),
// opened here by NativeLibrary beside the binding, never by it (CheckBuild refuses its feature bits). A missing test-only
// library is a failure, never a skip. Each list's count is asserted; each refusal's exact code is read. The proving keys load
// once a process: Keys() runs the transcript refusals before the first load. UNAUDITED.
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace Scaas.Ua.Tests;

/// <summary>ua-c's test-only library: its own load, wallet, spend handle and test door (<c>scaas_ua_vectors_pool_call</c>).</summary>
sealed unsafe class TestDoor
{
    const int ErrBuffer = 9;
    readonly delegate* unmanaged<ulong> _features;
    readonly delegate* unmanaged<int, byte*> _statusName;
    readonly delegate* unmanaged<byte*, byte*, IntPtr*, int> _fromMnemonic;
    readonly delegate* unmanaged<IntPtr, void> _walletFree, _spendFree;
    readonly delegate* unmanaged<IntPtr, byte*, byte*, byte*, IntPtr*, int> _poolSpend;
    readonly delegate* unmanaged<IntPtr, IntPtr, byte*, byte*, byte*, nuint*, int> _call, _pqzCall;
    readonly delegate* unmanaged<IntPtr, byte*, IntPtr*, int> _pqzSpend;
    readonly delegate* unmanaged<IntPtr, void> _pqzSpendFree;

    internal TestDoor(string path)
    {
        var lib = NativeLibrary.Load(path);
        _features = (delegate* unmanaged<ulong>)NativeLibrary.GetExport(lib, "scaas_ua_features");
        _statusName = (delegate* unmanaged<int, byte*>)NativeLibrary.GetExport(lib, "scaas_ua_status_name");
        _fromMnemonic = (delegate* unmanaged<byte*, byte*, IntPtr*, int>)NativeLibrary.GetExport(lib, "scaas_ua_wallet_from_mnemonic");
        _walletFree = (delegate* unmanaged<IntPtr, void>)NativeLibrary.GetExport(lib, "scaas_ua_wallet_free");
        _poolSpend = (delegate* unmanaged<IntPtr, byte*, byte*, byte*, IntPtr*, int>)NativeLibrary.GetExport(lib, "scaas_ua_wallet_pool_spend");
        _spendFree = (delegate* unmanaged<IntPtr, void>)NativeLibrary.GetExport(lib, "scaas_ua_pool_spend_free");
        _call = (delegate* unmanaged<IntPtr, IntPtr, byte*, byte*, byte*, nuint*, int>)NativeLibrary.GetExport(lib, "scaas_ua_vectors_pool_call");
        _pqzCall = (delegate* unmanaged<IntPtr, IntPtr, byte*, byte*, byte*, nuint*, int>)NativeLibrary.GetExport(lib, "scaas_ua_vectors_pqz_pool_call");
        _pqzSpend = (delegate* unmanaged<IntPtr, byte*, IntPtr*, int>)NativeLibrary.GetExport(lib, "scaas_ua_wallet_pqz_pool_spend");
        _pqzSpendFree = (delegate* unmanaged<IntPtr, void>)NativeLibrary.GetExport(lib, "scaas_ua_pqz_pool_spend_free");
    }

    static byte[] Z(string s) => Encoding.UTF8.GetBytes(s + "\0");
    string Name(int st) => st == 0 ? "" : Marshal.PtrToStringUTF8((IntPtr)_statusName(st))!;
    internal ulong Features() => _features();

    internal IntPtr Wallet(string words, string passphrase)
    {
        IntPtr w;
        fixed (byte* a = Z(words), b = Z(passphrase)) Assert.Equal("", Name(_fromMnemonic(a, b, &w)));
        return w;
    }

    internal void FreeWallet(IntPtr w) => _walletFree(w);
    internal void FreeSpend(IntPtr s) => _spendFree(s);

    internal IntPtr Spend(IntPtr w, byte[] ua, byte[] chainUid, byte[] token)
    {
        IntPtr s;
        fixed (byte* a = ua, c = chainUid, t = token) Assert.Equal("", Name(_poolSpend(w, a, c, t, &s)));
        return s;
    }

    internal IntPtr PqzSpend(IntPtr w, byte[] ua)
    {
        IntPtr s;
        fixed (byte* a = ua) Assert.Equal("", Name(_pqzSpend(w, a, &s)));
        return s;
    }

    internal void FreePqzSpend(IntPtr s) => _pqzSpendFree(s);

    /// <summary>(the status name, "" for ok; the JSON answer), of the Zether pool's test door or (pqz) the PQZ pool's.</summary>
    internal (string, string) Call(IntPtr w, IntPtr s, string cmd, string request, bool pqz = false)
    {
        var call = pqz ? _pqzCall : _call;
        var buf = new byte[1052672];
        nuint n = (nuint)buf.Length;
        int st;
        fixed (byte* c = Z(cmd), r = Z(request), o = buf) st = call(w, s, c, r, o, &n);
        if (st == ErrBuffer)
        {
            buf = new byte[(int)n];
            fixed (byte* c = Z(cmd), r = Z(request), o = buf) st = call(w, s, c, r, o, &n);
        }
        return st != 0 ? (Name(st), "") : ("", Encoding.UTF8.GetString(buf, 0, (int)n - 1));
    }
}

[Collection("wallet")]
public partial class PoolTests : IDisposable
{
    static readonly string Root = FindRoot();
    static readonly BigInteger R = BigInteger.Parse("073eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", System.Globalization.NumberStyles.HexNumber);
    static readonly JsonNode D = PV("derivations.json");
    static readonly Dictionary<string, JsonNode> Mn = Rows(Vec("smartcontracts/vectors/ua/keys.json")["mnemonics"]).ToDictionary(m => S(m!["id"]), m => m!);

    static string FindRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "smartcontracts", "vectors", "ua", "keys.json"))) return d.FullName;
        throw new FileNotFoundException("smartcontracts/vectors/ua not found above the test binary");
    }

    // --- JSON ---

    static JsonNode Vec(string p) => JsonNode.Parse(File.ReadAllText(Path.Combine(Root, p)))!;
    static JsonNode PV(string name) => Vec("smartcontracts/vectors/zether-pool/" + name);
    static JsonNode UV(string name) => Vec("smartcontracts/vectors/ua/" + name);
    static JsonArray Rows(JsonNode? n) => n!.AsArray();
    static string S(JsonNode? n) => n!.GetValue<string>();
    static string Js(JsonNode? n) => n?.ToJsonString() ?? "null";
    static JsonNode? C(JsonNode? n) => n?.DeepClone();
    static byte[] B(JsonNode? n) => B(S(n));
    static byte[] B(string s) => Convert.FromHexString(s.StartsWith("0x") ? s[2..] : s);
    static string Hx(byte[] b) => "0x" + Convert.ToHexStringLower(b);
    static byte[] Kk(byte[] b) => UA.Keccak256(b);
    static byte[] Kk(string s) => UA.Keccak256(Encoding.UTF8.GetBytes(s));
    static bool Has(JsonNode? r, string k) => r is JsonObject o && o.TryGetPropertyValue(k, out var v) && v is not null;
    static int I(JsonNode? n) => int.Parse(Num(n));

    /// <summary>A JSON number or a decimal string as its digits: the rows' two forms of one value.</summary>
    static string Num(JsonNode? n) => n is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : n!.ToJsonString();

    /// <summary>A flag as 0 or 1 (a JSON bool or number).</summary>
    static int Bit(JsonNode? n) => n is JsonValue v && (v.GetValueKind() == JsonValueKind.True || (v.GetValueKind() == JsonValueKind.Number && Num(v) == "1")) ? 1 : 0;

    static JsonArray A(params JsonNode?[] xs) => new(xs.Select(C).ToArray());

    static JsonObject Pick(JsonNode r, params string[] ks)
    {
        var o = new JsonObject();
        foreach (var k in ks) o[k] = C(r[k]);
        return o;
    }

    static JsonObject Merge(JsonNode a, JsonObject b)
    {
        var o = a.DeepClone().AsObject();
        foreach (var (k, v) in b) o[k] = C(v);
        return o;
    }

    static void Eq(object ctx, JsonNode? got, JsonNode? want) =>
        Assert.True(JsonNode.DeepEquals(got, want), $"{ctx}: got {Js(got)}, want {Js(want)}");

    static string Outcome(string st) => st == "" ? "accept" : st[2..];

    static void Same(object ctx, string got, JsonNode? want) => Assert.True(got == S(want), $"{ctx}: got {got}, want {S(want)}");

    /// <summary>(the status name, "" for ok; the decoded answer, null on a refusal).</summary>
    static (string St, JsonNode? R) Pj(Func<string> f)
    {
        try { return ("", JsonNode.Parse(f())); }
        catch (WalletException e) { return (e.Code, null); }
    }

    static string Code(Action a)
    {
        try { a(); return ""; }
        catch (WalletException e) { return e.Code; }
    }

    static (string St, JsonNode? R) Free(string cmd, JsonNode body) => Pj(() => Pool.Call(cmd, Js(body)));
    static (string St, JsonNode? R) Sp(PoolSpend s, string cmd, JsonNode body, PoolHandles? h = null) => Pj(() => s.Call(cmd, Js(body), h));
    static string Word(BigInteger x) => "0x" + Convert.ToHexStringLower(x.ToByteArray(isUnsigned: true, isBigEndian: true)).PadLeft(64, '0');
    static string PurposeHex(string p) => Hx(UA.PurposeTag(p));

    // --- fixtures ---

    readonly List<IDisposable> _keep = [];
    readonly List<Action> _free = [];
    readonly Dictionary<string, Wallet> _ws = [];

    public void Dispose()
    {
        for (var i = _keep.Count - 1; i >= 0; i--) _keep[i].Dispose();
        for (var i = _free.Count - 1; i >= 0; i--) _free[i]();
    }

    T Keep<T>(T x) where T : IDisposable { _keep.Add(x); return x; }
    Wallet W(string mid) => _ws.TryGetValue(mid, out var w) ? w : _ws[mid] = Keep(Wallet.FromMnemonic(Encoding.UTF8.GetBytes(S(Mn[mid]["words"])), Encoding.UTF8.GetBytes(S(Mn[mid]["passphrase"]))));
    PoolSpend Spend(JsonNode r, Wallet? w = null) => Keep((w ?? W(S(r["id"]))).PoolSpend(B(r["ua"]), B(r["chainUid"]), B(r["token"])));

    static readonly Lazy<TestDoor> Door = new(() =>
    {
        var p = Environment.GetEnvironmentVariable("SCAAS_UA_C_VECTORS_LIB") is { Length: > 0 } e ? e
            : Path.Combine(Root, "clients", "ua-c", "target", "vectors", "debug", LibUnderTest.File);
        var d = new TestDoor(p);
        Assert.NotEqual(0UL, d.Features() & UaLib.FeatureVectors);
        Assert.Equal(("", "{}"), d.Call(IntPtr.Zero, IntPtr.Zero, "unlock", "{}"));
        return d;
    });

    static (string St, JsonNode? R) VCall(string cmd, JsonNode body, IntPtr w = default, IntPtr s = default)
    {
        var (st, o) = Door.Value.Call(w, s, cmd, Js(body));
        return (st, st == "" ? JsonNode.Parse(o) : null);
    }

    static JsonNode Vok(string cmd, JsonNode body, IntPtr w = default, IntPtr s = default)
    {
        var (st, r) = VCall(cmd, body, w, s);
        Assert.True(st == "", $"{cmd}: {st}");
        return r ?? new JsonObject();
    }

    IntPtr VWallet(string mid)
    {
        var w = Door.Value.Wallet(S(Mn[mid]["words"]), S(Mn[mid]["passphrase"]));
        _free.Add(() => Door.Value.FreeWallet(w));
        return w;
    }

    IntPtr VSpend(JsonNode r, IntPtr w = default)
    {
        if (w == IntPtr.Zero) w = VWallet(S(r["id"]));
        var s = Door.Value.Spend(w, B(r["ua"]), B(r["chainUid"]), B(r["token"]));
        _free.Add(() => Door.Value.FreeSpend(s));
        return s;
    }

    static string SeedOf(JsonNode? ua) => S(Rows(D["seeds"]).First(r => S(r!["ua"]) == S(ua))!["id"]);

    // --- the surface and the door ---

    [Fact]
    public void StatusCodes44To64()
    {
        string[] names = ["UAPoolTranscript", "UAPoolCircuit", "UAPoolKeyMismatch", "UAPoolProof", "UAKemHashMismatch", "UAAnonRequestForeign",
            "UALeafMismatch", "UAAnonRequestUnverified",
            "UAPqzSeedReused", "UAPqzSealerUnusable", "UAPqzOpeningUnsupported", "UAPqzScopedKeyUnsupported",
            "UAPqzSinkCreditNeeded", "UAHandoffMismatch", "UAProofNotValid",
            "UAPaymentKemFamily", "UAPaymentRequestToken", "UAPaymentRequestLength", "UAPqzFeeUnmatched", "UAPqzKeyMismatch",
            "UATokenKeyExposureNotAccepted"];
        for (var i = 0; i < names.Length; i++) Assert.Equal(names[i], UaLib.StatusName(44 + i));
        Assert.Equal("UAStatusUnknown", UaLib.StatusName(65));
    }

    [Fact]
    public void BindingRefusesTheTestOnlyLibrary()
    {
        var e = Assert.Throws<LibraryMismatchException>(() => UaLib.CheckBuild(UaLib.AbiVersionRequired, Door.Value.Features()));
        Assert.Contains("vectors", e.Message);
        Assert.Equal(0UL, UaLib.Features() & UaLib.FeatureVectors);
    }

    [Fact]
    public void CommandsAreTheFacadeList()
    {
        // surface_is_full: the binding's list is ua-rs's POOL_COMMANDS, read from its source, not written here
        var src = File.ReadAllText(Path.Combine(Root, "clients/ua-rs/src/facade/zether_pool/cmd.rs"));
        var block = src[src.IndexOf("pub const POOL_COMMANDS")..];
        block = block[..block.IndexOf("\n];")];
        var names = Regex.Matches(block, @"\bc\(\s*""([A-Za-z]+)"",").Select(m => m.Groups[1].Value).ToList();
        var lst = Rows(JsonNode.Parse(Pool.Commands()));
        foreach (var c in lst)
        {
            var d = I(c!["doors"]);
            Assert.True(d != 0 && (d & ~15) == 0, Js(c));
        }
        Assert.Equal(names, lst.Select(c => S(c!["name"])).ToList());
        Assert.Equal(55, names.Count);
    }

    [Fact]
    public void RefusalsAtTheDoor()
    {
        Assert.Equal("", Free("poolTypeString", new JsonObject { ["name"] = "ZetherPoolRagequit" }).St);
        foreach (var k in new[] { "transcript", "key" })
            Eq(k, A(Free("poolTypeString", new JsonObject { ["name"] = "ZetherPoolRagequit", [k] = new JsonObject() }).St, null), A("UAArgument", null));
        JsonNode deep = "x";
        for (var i = 0; i < 9; i++) deep = new JsonArray(deep);
        Assert.Equal("UAArgument", Free("poolTypeString", new JsonObject { ["name"] = deep }).St);
        Assert.Equal("UAArgument", Pj(() => Pool.Call("poolTypeString", "{\"name\":\"" + new string('a', 1 << 20) + "\"}")).St);
        Assert.Equal("UAArgument", Free("poolNoSuchCommand", new JsonObject()).St);
        Assert.Equal("UAArgument", Free("poolAddress", new JsonObject { ["version"] = 1, ["k"] = 1 }).St);
        var s = Spend(Rows(D["seeds"])[0]!);
        Assert.Equal("UAArgument", Sp(s, "poolAddress", new JsonObject { ["version"] = 1, ["k"] = 1, ["transcript"] = new JsonObject() }).St);
    }

    // --- the proving keys: loaded once a process, the refusals first ---

    static readonly Lazy<bool> KeysLoaded = new(() =>
    {
        // the transcript is a byte input of the binding, never a command field: one byte changed and one byte long refused
        var tr = File.ReadAllBytes(Path.Combine(Root, "smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"));
        var changed = (byte[])tr.Clone();
        changed[tr.Length / 2] ^= 1;
        Assert.Equal("UAPoolTranscript", Code(() => Pool.KeysLoad(changed)));
        Assert.Equal("UAPoolTranscript", Code(() => Pool.KeysLoad([.. tr, 0])));
        Pool.KeysLoad(tr);
        Pool.KeysLoad(tr);
        return true;
    });

    [Fact]
    public void KeysThroughTheAbiAndReleaseProofs()
    {
        Assert.True(KeysLoaded.Value);
        var n = 0;
        var keys = Rows(Vec("smartcontracts/vectors/zether-pool/keys-release.json"));
        foreach (var r in keys)
        {
            var (st, got) = Free("poolKeyDigest", new JsonObject { ["circuitId"] = C(r!["circuitId"]) });
            if (st != "") continue;
            Eq(r["circuitId"]!, got!["digest"], r["digest"]);
            n++;
        }
        Assert.Equal(keys.Count, n); // review B-9: every row's digest, none skipped
        var pr = Rows(PV("proofs-release.json")["rows"]);
        (string, JsonNode?) Verify(int c, JsonNode r) => Free("poolVerifyRagequit", new JsonObject
        {
            ["circuitId"] = c,
            ["public"] = "0x" + string.Concat(Rows(r["public"]).Select(x => S(x)[2..])),
            ["proof"] = C(r["proof"]),
        });
        foreach (var c in new[] { 16, 17 })
        {
            var (st, got) = Verify(c, pr[c]!);
            Eq(c, A(pr[c]!["circuitId"], st, got), A(c, "", new JsonObject { ["verified"] = true }));
        }
        Assert.Equal(0, I(pr[0]!["circuitId"]));
        Assert.Equal("UAPoolCircuit", Verify(0, pr[0]!).Item1);
        Assert.Equal("UAPoolProof", Verify(16, pr[0]!).Item1);
        foreach (var c in new[] { 15, 18, 19, 20 }) Assert.Equal("UAPoolCircuit", Verify(c, pr[0]!).Item1);
    }

    [Fact]
    public void ProvingEndToEnd()
    {
        // seed 0's public deposit, then its ragequit (circuit 16) proved on the handle and verified by poolVerifyRagequit
        Assert.True(KeysLoaded.Value);
        var r = Rows(D["seeds"])[0]!;
        var s = Spend(r);
        var dom = new JsonObject { ["contract"] = C(r["token"]), ["chainId"] = 22779, ["chainUid"] = C(r["chainUid"]) };
        var shown = new JsonObject { ["amount"] = 1000, ["fee"] = 0, ["auditor"] = false, ["payee"] = null, ["groupTerms"] = false, ["attesting"] = null };
        var dep = new JsonObject { ["domain"] = C(dom), ["denomination"] = 1000, ["payee"] = null, ["nonce"] = 3, ["validUntilBlock"] = 1, ["creator"] = false, ["dummy"] = false };
        var (st, d) = Sp(s, "poolDepositPublic", new JsonObject { ["args"] = dep, ["shown"] = shown });
        Assert.Equal("", st);
        var opening = new JsonObject { ["v"] = 1000, ["label"] = C(d!["label"]), ["source"] = 2, ["nonce"] = 3, ["salt"] = C(d["fields"]!["salt"]) };
        JsonObject Args(JsonObject op) => new()
        {
            ["domain"] = C(dom),
            ["creator"] = false,
            ["index"] = 0,
            ["pages"] = new JsonArray(new JsonArray(C(d["leaf"]))),
            ["opening"] = new JsonObject { ["deposit"] = op },
            ["record"] = new JsonObject { ["depositor"] = C(r["ua"]), ["source"] = 2, ["nonce"] = 3 },
            ["validUntilBlock"] = 1,
        };
        JsonObject Rq() => new() { ["depositor"] = C(r["ua"]), ["value"] = 1000 };
        var (st2, q) = Sp(s, "poolRagequit", new JsonObject { ["args"] = Args((JsonObject)opening.DeepClone()), ["shown"] = Rq() });
        Eq("ragequit", A(st2, q?["circuitId"]), A("", 16));
        var v = Free("poolVerifyRagequit", new JsonObject { ["circuitId"] = 16, ["public"] = C(q!["public"]), ["proof"] = C(q["fields"]!["proof"]) });
        Eq("verified", A(v.St, v.R), A("", new JsonObject { ["verified"] = true }));
        var bad = Merge(opening, new JsonObject { ["v"] = 999 });
        Assert.NotEqual("", Sp(s, "poolRagequit", new JsonObject { ["args"] = Args(bad), ["shown"] = Rq() }).St);
    }

    // --- derivations.json ---

    [Fact]
    public void DerivationRows()
    {
        var n = 0;
        foreach (var r in Rows(D["seeds"]))
        {
            var s = Spend(r!);
            var a0 = Sp(s, "poolAddress", new JsonObject { ["version"] = 0, ["k"] = 0 });
            Eq(r!["id"]!, A(a0.St, a0.R), A("", new JsonObject { ["address"] = C(r["a0"]) }));
            foreach (var ver in Rows(r["versions"]))
                foreach (var a in Rows(ver!["addresses"]))
                {
                    var got = Sp(s, "poolAddress", new JsonObject { ["version"] = C(ver["version"]), ["k"] = C(a!["k"]) });
                    Eq($"{r["id"]} {ver["version"]} {a["k"]}", A(got.St, got.R), A("", new JsonObject { ["address"] = C(a["a"]) }));
                    n++;
                }
        }
        Assert.Equal(8, n);
        n = 0;
        foreach (var r in Rows(D["paymentKem"]))
        {
            var w = W(SeedOf(r!["ua"]));
            foreach (var ver in Rows(r["versions"]))
            {
                var k = Keep(w.PaymentKemKey(B(r["ua"]), (byte)I(r["family"]), ulong.Parse(Num(ver!["version"]))));
                var (pk, h) = k.Public();
                Eq($"{r["family"]} {ver["version"]}", A(Hx(pk), Hx(h)), A(ver["kemPk"], ver["kemPkHash"]));
                n++;
            }
        }
        Assert.Equal(4, n);
    }

    [Fact]
    public void ViewKeyRows()
    {
        var s = Spend(Rows(D["seeds"])[0]!);
        var vk = Rows(D["viewKeys"]);
        Assert.Equal(8, vk.Count);
        foreach (var r in vk)
        {
            var body = new JsonObject { ["tier"] = C(r!["tier"]), ["dedications"] = C(r["dedications"]) };
            if (I(r["scope"]) == 1) body["version"] = C(r["version"]);
            if (Has(r, "knownVersions")) body["knownVersions"] = C(r["knownVersions"]);
            var shown = Sp(s, "poolViewKeyExport", body);
            Eq(r["name"]!, A(shown.St, shown.R!.AsObject().ContainsKey("bytes"), shown.R["terms"]!["check"]), A("", false, r["check"]));
            var confirmed = Merge(body, new JsonObject { ["confirmed"] = C(r["check"]) });
            var got = Sp(s, "poolViewKeyExport", confirmed);
            Eq(r["name"]!, A(got.St, got.R!.AsObject().ContainsKey("bytes")), A("", false)); // review cx-F-7: never in JSON
            var key = s.ViewKeyExport(Js(confirmed));
            Assert.Equal(S(r["bytes"]), Hx(key));
            UaLib.Wipe(key);
            var c = S(r["check"]);
            var other = c[..^1] + (c[^1] == '0' ? "1" : "0");
            Assert.Equal("UAPolicyRefused", Code(() => s.ViewKeyExport(Js(Merge(body, new JsonObject { ["confirmed"] = other })))));
        }
        JsonNode Ints(JsonNode? v) => v is null ? A() : new JsonArray(Rows(v).Select(x => (JsonNode?)Num(x)).ToArray());
        var imp = Rows(D["viewKeyImport"]);
        Assert.Equal(16, imp.Count);
        var refused = 0;
        foreach (var r in imp)
        {
            var req = Js(Pick(r!, "named", "kemRecords"));
            var key = B(r["bytes"]);
            if (Has(r, "error"))
            {
                Assert.Equal("UA" + S(r["error"]), Code(() => Pool.ViewImport(key, req).View.Dispose()));
                refused++;
                continue;
            }
            var (v, out_) = Pool.ViewImport(key, req);
            if (S(r["name"]) == "genuine/full") // the view handle's export: terms by JSON, the bytes apart
            {
                var q = new JsonObject { ["dedications"] = new JsonArray(), ["knownVersions"] = new JsonArray("1") };
                var sh = JsonNode.Parse(v.Call("poolViewKeyExport", Js(q)))!;
                Assert.False(sh.AsObject().ContainsKey("bytes"));
                var k2 = v.ViewKeyExport(Js(Merge(q, new JsonObject { ["confirmed"] = C(sh["terms"]!["check"]) })));
                Assert.Equal("0x0100", Hx(k2[..2]));
            }
            v.Dispose();
            var got = JsonNode.Parse(out_)!;
            Eq(r["name"]!, got["check"], r["check"]);
            foreach (var k in new[] { "rebuilt", "outside", "knownVersions" }) Eq($"{r["name"]} {k}", Ints(got[k]), Ints(r[k]));
            if (Has(r, "genuineCheck")) Assert.False(JsonNode.DeepEquals(got["check"], r["genuineCheck"]), $"{r["name"]}: the genuine check");
        }
        Assert.Equal(11, refused);
    }

    [Fact]
    public void DerivationSecretRows()
    {
        // the test-only library: fs, seeds, rho / change / memo key, KEM seeds, box and record keys, malformed view keys
        var fs = Rows(D["fs"]);
        Assert.Equal(2, fs.Count);
        foreach (var r in fs)
            Eq(r!["name"]!, Vok("fs", new JsonObject { ["s"] = C(r["s"]), ["info"] = C(r["info"]), ["injectedFirstZero"] = Bit(r["injectedFirstZero"]) == 1 })["out"], r["out"]);
        var seeds = Rows(D["seeds"]);
        Assert.Equal(2, seeds.Count);
        foreach (var r in seeds)
        {
            var w = VWallet(S(r!["id"]));
            Eq(r["id"]!, Vok("seed", new JsonObject(), w)["bip39Seed"], r["bip39Seed"]);
            var s = VSpend(r, w);
            var c = Vok("chain", new JsonObject(), s: s);
            foreach (var k in new[] { "poolSeed", "fvkSeed", "ivkSeed", "ask", "nk", "ak", "o", "d0" }) Eq($"{r["id"]} {k}", c[k], r[k]);
            foreach (var ver in Rows(r["versions"]))
            {
                Eq(ver!["version"]!, Vok("ivkSeedV", new JsonObject { ["version"] = C(ver["version"]) }, s: s)["ivkSeedV"], ver["ivkSeedV"]);
                foreach (var a in Rows(ver["addresses"]))
                    Eq($"{r["id"]} {ver["version"]} {a!["k"]}", Vok("diversifier", new JsonObject { ["version"] = C(ver["version"]), ["k"] = C(a["k"]) }, s: s)["d"], a["d"]);
            }
        }
        var s0 = VSpend(seeds[0]!);
        var rho = Rows(D["rho"]);
        Assert.Equal(3, rho.Count);
        foreach (var r in rho) Eq(r!["name"]!, Vok("rho", Pick(r, "source", "nonce", "salt", "owner"), s: s0)["rho"], r["rho"]);
        var ch = D["change"]!;
        Eq("lineage", Vok("rhoChange", new JsonObject { ["nf"] = C(ch["nf"]) }, s: s0)["rho"], ch["lineage"]);
        var free = Rows(ch["free"]);
        Assert.Equal(2, free.Count);
        foreach (var x in free) Eq("free", Vok("rhoChange", new JsonObject { ["nf"] = C(ch["nf"]), ["owner2"] = C(x!["owner2"]) }, s: s0)["rho"], x["rho"]);
        var m = D["creatorMemoKey"]!;
        Eq("memo key", Vok("creatorMemoKey", new JsonObject { ["leaf"] = C(m["leaf"]) }, s: s0)["key"], m["key"]);
        Assert.Equal("UAArgument", VCall("creatorMemoKey", new JsonObject { ["leaf"] = Word(R) }, s: s0).St); // a word >= r refused
        Assert.Equal("", VCall("creatorMemoKey", new JsonObject { ["leaf"] = Word(R - 1) }, s: s0).St); // r - 1 the accept twin
        var n = 0;
        foreach (var r in Rows(D["paymentKem"]))
        {
            var w = VWallet(SeedOf(r!["ua"]));
            var vs = new JsonArray(Rows(r["versions"]).Select(v => C(v!["version"])).ToArray());
            var got = Vok("paymentKemRoot", new JsonObject { ["ua"] = C(r["ua"]), ["family"] = C(r["family"]), ["versions"] = vs }, w);
            Eq("root", got["root"], r["root"]);
            var i = 0;
            foreach (var ver in Rows(r["versions"]))
            {
                Eq($"{r["family"]} {ver!["version"]}", got["seeds"]![i++], ver["seed"]);
                n++;
            }
        }
        Assert.Equal(4, n);
        var bx = D["box"]!;
        var h0 = Rows(bx["handles"])[0]!;
        Assert.Equal("spend", S(h0["name"]));
        var g = Vok("boxKeyAad", new JsonObject(), s: s0);
        Eq("box", A(g["key"], g["aad"]), A(h0["key"], h0["aad"]));
        string[] fields = ["branchSeed", "ua", "chainUid", "token", "tier", "scope", "version"];
        var brows = Rows(bx["handles"]).Concat(Rows(bx["changed"]!["rows"])).ToList();
        Assert.Equal(10, brows.Count);
        foreach (var r in brows)
        {
            var got = Vok("boxKeyAad", Pick(r!, fields));
            Eq(Js(r), A(got["key"], got["aad"]), A(r["key"], r["aad"]));
        }
        var rec = D["record"]!;
        for (var i = 0; i < 2; i++)
        {
            var r = Rows(rec["handles"])[i]!;
            var got = Vok("recordKeyAad", new JsonObject { ["type"] = C(r["type"]), ["uaScope"] = i == 1 }, s: s0);
            Eq(r["name"]!, A(got["key"], got["aad"]), A(r["key"], r["aad"]));
        }
        var rrows = Rows(rec["handles"]).Concat(Rows(rec["changed"]!["rows"])).ToList();
        Assert.Equal(5, rrows.Count);
        foreach (var r in rrows)
        {
            var got = Vok("recordKeyAad", Pick(r!, [.. fields, "type", "recordScope", "label"]));
            Eq(Js(r), A(got["key"], got["aad"]), A(r["key"], r["aad"]));
        }
        var mal = Rows(D["viewKeyMalformed"]);
        Assert.Equal(61, mal.Count);
        var accepted = 0;
        foreach (var r in mal)
        {
            var (st, got) = VCall("viewKeyParse", new JsonObject { ["bytes"] = C(r!["bytes"]) });
            if (r.AsObject().ContainsKey("accept"))
            {
                Eq(r["name"]!, A(st, got), A("", new JsonObject()));
                accepted++;
            }
            else Eq(r["name"]!, A(st, got), A("UA" + S(r["error"]), null));
        }
        Assert.Equal(10, accepted);
    }

    // Review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code.
    [Fact]
    public void AspRows()
    {
        var asp = Rows(PV("trees.json")["asp"]!["rows"]);
        Assert.Equal(6, asp.Count);
        foreach (var r in asp)
        {
            var body = new JsonObject { ["list"] = C(r!["list"]) };
            if (Has(r, "label")) body["label"] = C(r["label"]);
            var (st, got) = Free("poolAspTree", body);
            Same(r["name"]!, Outcome(st), r["outcome"]);
            if (st == "") Eq(r["name"]!, A(got!["root"], got["path"]), A(r["root"], r["path"]));
            else Assert.Null(got);
        }
    }

    // --- delivery.json `sealing` (`rows` has no ua-rs reader: controller call 25e) ---

    [Fact]
    public void DeliveryRows()
    {
        var sl = PV("delivery.json")["sealing"]!;
        var req = Rows(sl["requests"]);
        Assert.Equal(30, req.Count);
        foreach (var r in req)
        {
            var p = r!["paying"]!;
            var (st, got) = Free("poolRequestCheck", new JsonObject { ["request"] = C(r["fields"]), ["chainUid"] = C(p["chainUid"]), ["token"] = C(p["token"]) });
            Same(r["name"]!, Outcome(st), r["outcome"]);
            if (st == "") Eq(r["name"]!, A(Num(got!["kemVersion"]), got["k"], got["aK"]), A(Num(r["kemVersion"]), r["k"], r["aK"]));
            else Assert.Null(got);
        }
        var res = Rows(sl["resends"]);
        Assert.Equal(14, res.Count);
        foreach (var r in res)
        {
            var (st, got) = Free("poolResendCheck", new JsonObject { ["resend"] = C(r!["fields"]) });
            Same(r["name"]!, Outcome(st), r["outcome"]);
            if (st == "") Eq(r["name"]!, A(Num(got!["leafIndex"]), Num(got["kemVersion"])), A(Num(r["leafIndex"]), Num(r["kemVersion"])));
            else Assert.Null(got);
        }
        var c = sl["control"]!;
        var q = c["request"]!;
        var ctl = Free("poolRequestCheck", new JsonObject { ["request"] = C(q), ["chainUid"] = C(q["chainUid"]), ["token"] = C(q["token"]) });
        Eq("control", A(ctl.St, ctl.R!["kemVersion"], ctl.R["k"]), A("", 1, 1));
        var s = Spend(Rows(D["seeds"])[0]!);
        var body = new JsonObject { ["version"] = 1, ["leafIndex"] = 41, ["leaf"] = C(c["leaf"]), ["kemCt"] = C(c["kemCt"]), ["sealedNote"] = C(c["sealedNote"]) };
        var (st2, g) = Sp(s, "poolOpenDelivery", body);
        var n = c["opened"]!;
        Eq("open", A(st2, g!["position"], Num(g["v"]), g["label"]), A("", 41, Num(n["v"]), n["label"]));
        Eq("open", A(Bit(g["passed"]), Num(g["k"])), A(Bit(n["passed"]), Num(n["k"])));
        Assert.False(g.AsObject().ContainsKey("rho"));
        Assert.DoesNotContain(S(n["rho"])[2..], Js(g));
    }

    [Fact]
    public void DeliverySecretRows()
    {
        var sl = PV("delivery.json")["sealing"]!;
        var seal = Rows(sl["sealed"]);
        Assert.Equal(3, seal.Count);
        foreach (var r in seal)
        {
            var got = Vok("sealTo", Pick(r!, "kemSeed", "m", "e", "chainUid", "token", "note", "owner"));
            foreach (var k in new[] { "kemPkHash", "kemCt", "sealedNote", "leaf", "aad" }) Eq($"{r["name"]} {k}", got[k], r[k]);
            var key = Vok("deliveryKey", new JsonObject { ["kemSecret"] = C(r["kemSecret"]), ["chainUid"] = C(r["chainUid"]), ["token"] = C(r["token"]), ["anchor"] = C(got["leaf"]) });
            Eq(r["name"]!, A(key["key"], key["aad"]), A(r["key"], r["aad"]));
            if (r["creatorMemo"] is JsonObject m)
            {
                var b = new JsonObject
                {
                    ["fvkSeed"] = C(m["fvkSeed"]),
                    ["chainUid"] = C(r["chainUid"]),
                    ["token"] = C(r["token"]),
                    ["leaf"] = C(got["leaf"]),
                    ["owner"] = C(r["owner"]),
                    ["passed"] = C(r["note"]!["passed"]),
                };
                Eq(r["name"]!, Vok("creatorMemoSeal", b)["memo"], m["memo"]);
            }
        }
        var op = Rows(sl["openings"]);
        Assert.Equal(26, op.Count);
        foreach (var r in op)
        {
            switch (S(r!["mode"]))
            {
                case "delivery":
                    {
                        var (st, got) = VCall("openWith", Pick(r, "kemSeed", "kemCt", "sealedNote", "chainUid", "token", "leaf", "owner"));
                        Same(r["name"]!, Outcome(st), r["outcome"]);
                        var n = r["note"];
                        if (st == "")
                            Eq(r["name"]!, A(Num(got!["v"]), got["label"], got["rho"], Bit(got["passed"]), Num(got["k"])),
                                A(Num(n!["v"]), n["label"], n["rho"], Bit(n["passed"]), Num(n["k"])));
                        else Assert.Null(got);
                        break;
                    }
                case "aead":
                    {
                        var k = Vok("deliveryKey", new JsonObject { ["kemSecret"] = "0x" + new string('0', 64), ["chainUid"] = C(r["chainUid"]), ["token"] = C(r["token"]), ["anchor"] = C(r["anchor"]) });
                        Assert.Equal(I(r["family"]) == 1, JsonNode.DeepEquals(k["aad"], r["aad"]));
                        byte[]? pt = null;
                        var st = Code(() => pt = UaLib.AeadOpen(UaLib.AeadAes256GcmSiv, B(r["key"]), new byte[12], B(r["aad"]), B(r["sealedNote"])));
                        Same(r["name"]!, Outcome(st), r["outcome"]);
                        if (st == "") Assert.Equal(S(r["plaintext"]), Hx(pt!));
                        break;
                    }
                case "creatorMemo":
                    {
                        var (st, got) = VCall("creatorMemoOpen", Pick(r, "fvkSeed", "chainUid", "token", "leaf", "memo"));
                        Same(r["name"]!, Outcome(st), r["outcome"]);
                        if (st == "") Eq(r["name"]!, A(got!["owner"], Bit(got["passed"])), A(r["owner"], Bit(r["passed"])));
                        break;
                    }
                default: Assert.Fail($"{r["name"]}: mode {r["mode"]}"); break;
            }
        }
        var c = sl["control"]!;
        var fx = seal[0]!;
        var s = VSpend(Rows(D["seeds"])[0]!);
        var body = new JsonObject
        {
            ["request"] = C(c["request"]),
            ["note"] = Merge(c["note"]!, new JsonObject { ["passed"] = 0 }),
            ["m"] = C(fx["m"]),
            ["e"] = C(fx["e"]),
            ["creator"] = false,
        };
        Eq("control sealed", Pick(Vok("sealDelivery", body, s: s), "leaf", "kemCt", "sealedNote"), Pick(c, "leaf", "kemCt", "sealedNote"));
    }

    // --- typed.json (typed_ops.json's exclusion row), through the builders ---

    /// <summary>typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as zether_pool_typed.rs does.</summary>
    static class Gen
    {
        static readonly string Z32 = "0x" + new string('0', 64);
        internal static string W(string tag) => Hx(Kk(tag));

        internal static string Bytes(string tag, int n)
        {
            var o = new List<byte>();
            for (var j = 0; o.Count < n; j++) o.AddRange(Kk($"{tag}/{j}"));
            return Hx([.. o.Take(n)]);
        }

        internal static JsonObject G1(string tag) => new() { ["x0"] = W(tag + ".x0"), ["x1"] = W(tag + ".x1"), ["y0"] = W(tag + ".y0"), ["y1"] = W(tag + ".y1") };
        internal static JsonObject O() => new() { ["x0"] = Z32, ["x1"] = Z32, ["y0"] = Z32, ["y1"] = Z32 };
        internal static string Scalar(string tag) => Word(BigInteger.Remainder(new BigInteger(Kk(tag), isUnsigned: true, isBigEndian: true), R));
        internal static JsonObject Pok(string tag) => new() { ["a"] = G1(tag + ".a"), ["zV"] = Scalar(tag + ".zV"), ["zR0"] = Scalar(tag + ".zR0"), ["zR1"] = Scalar(tag + ".zR1") };

        internal static JsonObject Delivery(bool populated) => populated
            ? new() { ["kemScheme"] = 1, ["kemCt"] = Bytes("kemCt", 1600), ["sealedNote"] = Bytes("sealedNote", 93), ["creatorMemo"] = Bytes("memo", 49) }
            : new() { ["kemScheme"] = 0, ["kemCt"] = "0x", ["sealedNote"] = "0x", ["creatorMemo"] = "0x" };

        internal static JsonObject Link(bool on)
        {
            var d = new JsonObject();
            foreach (var k in new[] { "cA", "dA", "cCp", "a1", "a2", "a3" }) d[k] = on ? G1("link." + k) : O();
            foreach (var k in new[] { "zL", "zT", "zR0", "zR1" }) d[k] = on ? Scalar("link." + k) : "0";
            d["pok"] = on ? Pok("link.pok") : new JsonObject { ["a"] = O(), ["zV"] = "0", ["zR0"] = "0", ["zR1"] = "0" };
            return d;
        }

        internal static JsonObject DepositHidden(bool populated)
        {
            var tr = new JsonObject
            {
                ["accSeq"] = 7,
                ["sendCounter"] = 3,
                ["validUntilBlock"] = "1000000",
                ["salt"] = Bytes("t.salt", 16),
                ["beneficiaryUA"] = W("t.beneficiaryUA"),
                ["decoyFee"] = "0",
                ["yFrom"] = G1("t.yFrom"),
                ["dOut"] = G1("t.dOut"),
                ["cDeb"] = G1("t.cDeb"),
                ["legs"] = new JsonArray(new JsonObject { ["yTo"] = G1("hPool"), ["cOut"] = G1("t.cOut"), ["cAud"] = G1("t.cAud"), ["dAud"] = G1("t.dAud") }),
                ["sealedMemo"] = Bytes("t.sealedMemo", 77),
            };
            var sigma = new JsonObject { ["cCp"] = G1("sigma.cCp"), ["a1"] = G1("sigma.a1"), ["a2"] = G1("sigma.a2"), ["pok"] = Pok("sigma.pok") };
            foreach (var k in new[] { "zV", "zS", "zR0", "zR1" }) sigma[k] = Scalar("sigma." + k);
            return new()
            {
                ["depositor"] = W("depositor"),
                ["transfer"] = tr,
                ["leaf"] = W("leaf"),
                ["label"] = W("label"),
                ["delivery"] = Delivery(populated),
                ["validUntilBlock"] = 999000,
                ["transferProof"] = Bytes("transferProof", 1312),
                ["sigma"] = sigma,
                ["depositProof"] = Bytes("depositProof", 384),
            };
        }

        internal static JsonObject DepositPublic() => new()
        {
            ["depositor"] = W("pub.depositor"),
            ["denomination"] = 1000000,
            ["rightPair"] = W("pub.rightPair"),
            ["salt"] = Bytes("pub.salt", 16),
            ["nonce"] = 4,
            ["delivery"] = Delivery(true),
            ["validUntilBlock"] = 998000,
        };

        internal static JsonObject Withdraw(int leg, bool on, bool populated)
        {
            var x = new JsonObject { ["leg"] = leg, ["recipient"] = W("w.recipient"), ["amount"] = 250000, ["relayer"] = W("w.relayer"), ["fee"] = 1500, ["validUntilBlock"] = 997000 };
            foreach (var k in new[] { "root", "aspRoot", "nullifier", "changeLeaf" }) x[k] = W("w." + k);
            return new() { ["w"] = x, ["delivery"] = Delivery(populated), ["link"] = Link(on), ["linkOn"] = on };
        }

        internal static JsonObject WithdrawHidden(bool on, bool populated)
        {
            var x = new JsonObject { ["fee"] = 900, ["validUntilBlock"] = 996000 };
            foreach (var k in new[] { "root", "aspRoot", "nullifier", "changeLeaf", "recipient", "wMemo", "relayer" }) x[k] = W("wh." + k);
            var credit = new JsonObject
            {
                ["cW"] = G1("c.cW"),
                ["dW"] = G1("c.dW"),
                ["cWa"] = on ? G1("c.cWa") : O(),
                ["dWa"] = on ? G1("c.dWa") : O(),
                ["cCpW"] = G1("c.cCpW"),
            };
            return new() { ["w"] = x, ["credit"] = credit, ["delivery"] = Delivery(populated), ["link"] = Link(on), ["linkOn"] = on };
        }

        internal static JsonObject Ragequit() => new()
        {
            ["label"] = W("rq.label"),
            ["leafIndex"] = 41,
            ["amount"] = 500000,
            ["nullifier"] = W("rq.nullifier"),
            ["validUntilBlock"] = 995000,
            ["proof"] = Bytes("rq.proof", 512),
        };

        internal static JsonObject AspRoot() => new() { ["root"] = W("asp.root"), ["seq"] = 12, ["validUntilBlock"] = 994000 };

        /// <summary>(the builder command, the named fields) of a typed.json row.</summary>
        internal static (string, JsonObject) Row(string name) => name switch
        {
            "depositHidden/delivery" => ("poolTypedDepositHidden", DepositHidden(true)),
            "depositHidden/self" => ("poolTypedDepositHidden", DepositHidden(false)),
            "depositPublic" => ("poolTypedDepositPublic", DepositPublic()),
            "withdraw/public/link" => ("poolTypedWithdraw", Withdraw(1, true, true)),
            "withdraw/zether/nolink" => ("poolTypedWithdraw", Withdraw(2, false, false)),
            "withdrawHidden/link" => ("poolTypedWithdrawHidden", WithdrawHidden(true, true)),
            "withdrawHidden/nolink" => ("poolTypedWithdrawHidden", WithdrawHidden(false, false)),
            "ragequit" => ("poolTypedRagequit", Ragequit()),
            "aspRoot" => ("poolTypedAspRoot", AspRoot()),
            _ => throw new ArgumentException(name),
        };
    }

    static JsonObject Dom(JsonNode tv)
    {
        var d = tv["domain"]!;
        return new() { ["contract"] = C(d["verifyingContract"]), ["chainId"] = C(d["chainId"]), ["chainUid"] = C(d["salt"]) };
    }

    static BigInteger HexInt(string s) => BigInteger.Parse("0" + s[2..], System.Globalization.NumberStyles.HexNumber);

    [Fact]
    public void TypedRows()
    {
        var tv = PV("typed.json");
        var zp = PurposeHex("zether-pool");
        var structs = Rows(tv["structs"]);
        Assert.Equal(10, structs.Count);
        foreach (var r in structs)
        {
            var (st, got) = Free("poolTypeString", new JsonObject { ["name"] = C(r!["name"]) });
            var ts = S(got!["typeString"]);
            Eq(r["name"]!, A(st, ts, Hx(Kk(ts))), A("", r["typeString"], r["typehash"]));
        }
        var ex = Free("poolTypeString", new JsonObject { ["name"] = "UAZetherPoolExclude" });
        Eq("exclude", A(ex.St, ex.R), A("UAArgument", null));
        var trows = Rows(tv["rows"]);
        Assert.Equal(9, trows.Count);
        foreach (var r in trows)
        {
            var (cmd, fields) = Gen.Row(S(r!["name"]));
            var (st, x) = Free(cmd, new JsonObject { ["domain"] = Dom(tv), ["fields"] = C(fields) });
            Assert.Equal("", st);
            if (Has(r, "statementDigest"))
            {
                Eq(r["name"]!, x!["statementDigest"], r["statementDigest"]);
                var ctx = HexInt(S(x["ctx"]));
                Assert.Equal(Num(r["ctx"]), ctx.ToString());
                Assert.Equal(BigInteger.Remainder(HexInt(S(r["statementDigest"])), R), ctx);
            }
            else Eq(r["name"]!, A(x!["statementDigest"], x["ctx"]), A(null, null));
            if (Has(r, "signedDigest")) Eq(r["name"]!, A(x["signedDigest"], x["purpose"]), A(r["signedDigest"], zp));
            else Eq(r["name"]!, A(x["signedDigest"], x["purpose"]), A(null, null));
            // no caller-supplied hash: a hash field or chainUid among the named fields refused
            foreach (var k in new[] { "deliveryHash", "sigmaHash", "creditHash", "auditorLinkHash", "transferProofHash", "depositProofHash", "proofHash", "chainUid" })
            {
                var bad = Free(cmd, new JsonObject { ["domain"] = Dom(tv), ["fields"] = Merge(fields, new JsonObject { [k] = "0x" + string.Concat(Enumerable.Repeat("01", 32)) }) });
                Eq($"{r["name"]} {k}", A(bad.St, bad.R), A("UAArgument", null));
            }
        }
        // the exclusion row: an unbound relayer and fee recipient zeroed
        var op = Vec("smartcontracts/vectors/typed/typed_ops.json")["ops"]!["UAZetherPoolExclude"]!;
        var dm = op["domains"]!["gov_router"]!;
        var dd = dm["domain"]!;
        var body = new JsonObject { ["router"] = C(dd["verifyingContract"]), ["chainId"] = C(dd["chainId"]), ["chainUid"] = C(dd["salt"]), ["message"] = C(op["message"]) };
        var e = Free("poolTypedExclude", body);
        Eq("exclusion", A(e.St, e.R!["signedDigest"], e.R["purpose"]), A("", dm["digest"], PurposeHex("metatx")));
        Assert.Equal("0", Num(op["message"]!["mode"]));
        var m = Merge(op["message"]!, new JsonObject { ["relayer"] = "0x" + new string('0', 38) + "aa", ["feeRecipient"] = "0x" + new string('0', 38) + "bb" });
        e = Free("poolTypedExclude", Merge(body, new JsonObject { ["message"] = m }));
        Eq("unbound", A(e.St, e.R!["signedDigest"], e.R["signed"]!["message"]!["relayer"]), A("", dm["digest"], "0x" + new string('0', 40)));
    }

    [Fact]
    public void CustodyRows()
    {
        var tv = PV("typed.json");
        var zp = PurposeHex("zether-pool");
        var c = tv["custody"]!;
        string m1 = "0x" + string.Concat(Enumerable.Repeat("01", 32)), m2 = "0x" + string.Concat(Enumerable.Repeat("02", 32));
        JsonNode CustodyDeposit(JsonNode? payee, JsonNode? msig, JsonNode? member)
        {
            var (st, got) = Free("poolTypedCustodyDeposit", new JsonObject { ["msig"] = C(msig), ["member"] = C(member), ["domain"] = Dom(tv), ["deposit"] = Gen.DepositPublic(), ["payee"] = C(payee) });
            Assert.Equal("", st);
            return got!;
        }
        var t0 = Free("poolTypeString", new JsonObject { ["name"] = "ZetherPoolCustody" });
        var ts = S(t0.R!["typeString"]);
        Eq("custody", A(t0.St, ts, Hx(Kk(ts))), A("", c["typeString"], c["typehash"]));
        var dep = Free("poolTypedDepositPublic", new JsonObject { ["domain"] = Dom(tv), ["fields"] = Gen.DepositPublic() }).R!;
        var crows = Rows(c["rows"]);
        Assert.Equal(6, crows.Count);
        foreach (var r in crows)
        {
            var m = r!["message"]!;
            JsonNode? dg;
            if (I(m["role"]) == 1)
            {
                var dr = r["depositRecord"]!;
                Eq(r["name"]!, dep["signedDigest"], dr["depositDigest"]);
                var x = CustodyDeposit(dr["payee"], m["msig"], m["member"]);
                dg = x["signedDigest"];
                Eq(r["name"]!, A(x["purpose"], x["signed"]!["message"]!["recordDigest"]), A(zp, m["recordDigest"]));
            }
            else
            {
                var (st, got) = Free("poolTypedCustody", Pick(m, "msig", "member", "role", "recordDigest"));
                Assert.Equal("", st);
                dg = got!["digest"];
            }
            Eq(r["name"]!, dg, r["typedDigest"]);
            if (Has(r, "uaMessage")) Assert.Equal(S(r["uaMessage"]), Hx(UA.UAMessage((ushort)I(r["memberKind"]), B(zp), B(dg))));
        }
        var na = Free("poolTypedCustodyDeposit", new JsonObject { ["msig"] = m1, ["member"] = m2, ["domain"] = Dom(tv), ["deposit"] = Gen.AspRoot(), ["payee"] = null });
        Eq("not a deposit", A(na.St, na.R), A("UAArgument", null));
        var rec = c["depositRecord"]!;
        var t1 = Free("poolTypeString", new JsonObject { ["name"] = "ZetherPoolCustodyDeposit" });
        ts = S(t1.R!["typeString"]);
        Eq("deposit record", A(t1.St, ts, Hx(Kk(ts))), A("", rec["typeString"], rec["typehash"]));
        var rr = Rows(rec["rows"]);
        Assert.Equal(7, rr.Count);
        foreach (var r in rr)
        {
            JsonNode? payee = S(r!["name"]) == "self" ? null : Pick(r, "recipient", "kemVersion", "kemPkHash", "k", "aK");
            var x = CustodyDeposit(payee, m1, m2);
            Eq(r["name"]!, x["signed"]!["message"]!["recordDigest"], r["recordDigest"]);
            Assert.False(JsonNode.DeepEquals(r["recordDigest"], r["depositDigest"]), $"{r["name"]}: the record's digest is the deposit's");
        }
        // the cosigner's check, 25 rows; review E-5: the msig's first structure and its current ones (the row's, none: the
        // first); the members as read (the row's `membersRead` when it names them) give key data only
        var sc = c["scenario"]!;
        var checks = Rows(c["checks"]);
        Assert.Equal(25, checks.Count);
        foreach (var r in checks)
        {
            var members = new JsonArray(Rows(r!["membersRead"] ?? sc["members"]).Select(m => (JsonNode?)Pick(m!, "kind", "id", "keyData")).ToArray());
            var a = r!["attestation"]!;
            var att = Merge(a["message"]!, new JsonObject { ["signature"] = C(a["signature"]) });
            JsonObject asked;
            switch (I(r["role"]))
            {
                case 1: asked = new() { ["deposit"] = Merge(r["record"]!, new JsonObject { ["payee"] = C(r["payee"]) }) }; break;
                case 2: asked = new() { ["kemRecord"] = C(r["record"]) }; break;
                default:
                    {
                        JsonNode? req = null;
                        foreach (var (_, q) in sc["requests"]!.AsObject())
                            if (JsonNode.DeepEquals(Free("poolPaymentRequestRecord", new JsonObject { ["record"] = C(q) }).R!["digest"], r["asked"])) req = q;
                        JsonNode? kept = r["kept"] is JsonObject k ? Merge(k["message"]!, new JsonObject { ["signature"] = C(k["signature"]) }) : null;
                        asked = new() { ["request"] = new JsonObject { ["record"] = C(req), ["kept"] = kept, ["registered"] = C(r["registeredKemPkHash"]) } };
                        break;
                    }
            }
            var (st, got) = Free("poolCustodyCheck", new JsonObject { ["msig"] = C(sc["msig"]), ["first"] = C(sc["first"]), ["structures"] = C(r["structures"]) ?? new JsonArray(), ["members"] = C(members), ["asked"] = asked, ["attestation"] = att });
            var outcome = S(r["outcome"]);
            if (outcome == "verified") Eq(r["name"]!, A(st, got), A("", new JsonObject { ["verified"] = C(r["member"]) }));
            else if (outcome == "notVerified") Eq(r["name"]!, A(st, got), A("", "notVerified"));
            else Eq(r["name"]!, A(st, got), A("UA" + outcome, null));
        }
    }

    [Fact]
    public void CustodyAttestRows()
    {
        // typed.json `attesting` (7) on seed A's handle for the scenario's msig, signed by member A (its native key imported,
        // keccak256("custody.key.A")) through the spend door: the own three each the cosigner row's; another seed's refused
        var tv = PV("typed.json");
        var c = tv["custody"]!;
        var sc = c["scenario"]!;
        var w = W(S(sc["seeds"]!["A"]));
        var a = Keep(w.ImportNativeKey((uint)Array.IndexOf(UaLib.Networks, "evm"), Kk("custody.key.A")));
        var s = Keep(w.PoolSpend(B(sc["msig"]), B(sc["chainUid"]), B(sc["token"])));
        var h = new PoolHandles(Signers: [a]);
        var reg = Hx(Kk(B(sc["kemRecords"]!["A1"]!["kemPk"])));
        var at = Rows(c["attesting"]);
        Assert.Equal(7, at.Count);
        foreach (var r in at)
        {
            var role = I(r!["role"]);
            var twin = Rows(c["checks"]).First(x => S(x!["name"]) == $"role{role}/native")!;
            JsonObject rec = role switch
            {
                1 => new() { ["deposit"] = new JsonObject { ["domain"] = Dom(r), ["deposit"] = C(r["deposit"]), ["payee"] = null, ["delivery"] = C(r["delivery"]) } },
                2 => new() { ["kemRecord"] = Merge(r["record"]!, new JsonObject { ["kemPkHash"] = Hx(Kk(B(r["record"]!["kemPk"]))) }) },
                _ => new() { ["request"] = new JsonObject { ["record"] = C(r["record"]), ["registered"] = reg } },
            };
            var ta = twin["attestation"]!;
            var shown = new JsonObject { ["msig"] = C(sc["msig"]), ["member"] = C(ta["message"]!["member"]), ["role"] = role };
            // the decoded record first (shown without its record signs nothing), then the attestation over it (Codex P4-3)
            var (st, got) = Sp(s, "poolCustodyAttest", new JsonObject { ["record"] = C(rec), ["shown"] = C(shown) }, h);
            if (st == "")
            {
                shown["record"] = C(got!["record"]);
                (st, got) = Sp(s, "poolCustodyAttest", new JsonObject { ["record"] = rec, ["shown"] = shown }, h);
            }
            if (S(r["outcome"]) == "Argument")
            {
                Eq(r["name"]!, A(st, got), A("UAArgument", null));
                continue;
            }
            Eq(r["name"]!, A(st, got!["attestation"]), A("", Merge(ta["message"]!, new JsonObject { ["signature"] = C(ta["signature"]) })));
            Eq(r["name"]!, A(got["attestation"]!["recordDigest"], got["record"]!["role"]), A(r["recordDigest"], role));
        }
    }

    // --- the registration call, the class (b) routes, the payment records ---

    [Fact]
    public void RegistrationCalldataRows()
    {
        var rc = UV("portable.json")["registrationCalldata"]!;
        var rr = Rows(rc["rows"]);
        var seen = new HashSet<string>();
        foreach (var r in rr)
        {
            var n = I(r!["paymentKemCount"]);
            Assert.Equal(n, Rows(r["args"]!["attrs"]!["paymentKems"]).Count);
            var cd = S(JsonNode.Parse(Pool.RegistryCalldata(Js(r["args"])))!["calldata"]);
            Eq($"{r["entry"]} {n}", A(cd, cd[..10]), A(r["calldata"], r["selector"]));
            seen.Add($"{r["entry"]} {n}");
        }
        Assert.Equal(18, seen.Count);
        var reg = rc["uaRegistered"]!;
        Assert.Equal(S(reg["topic0"]), Hx(Kk(S(reg["signature"]))));
        Assert.Equal("UAArgument", Code(() => Pool.RegistryCalldata(Js(Merge(rr[0]!["args"]!, new JsonObject { ["entry"] = "setKemKey" })))));
        Assert.Equal("UAArgument", Code(() => Pool.RegistryCalldata(Js(Merge(rr[0]!["args"]!, new JsonObject { ["extra"] = 1 })))));
    }

    [Fact]
    public void ClassBRoutesRefuseThePoolPurpose()
    {
        // the binding's msig route (UASig with `msig`) takes no record: the record half of R4-1 has no export here
        byte[] zp = UA.PurposeTag("zether-pool"), mt = UA.PurposeTag("metatx"), digest = Enumerable.Repeat((byte)7, 32).ToArray();
        var k = Keep(W("pq_kat").UAKey(0x0108, 0, 0));
        Assert.Equal("UAArgument", Code(() => k.SignUA(zp, digest)));
        Assert.Equal("", Code(() => k.SignUA(mt, digest)));
        string Req(byte[] p) => new JsonObject { ["purpose"] = Hx(p), ["digest"] = Hx(digest), ["key"] = 0 }.ToJsonString();
        Assert.Equal("UAArgument", Code(() => UaLib.UASig(Req(zp), [k])));
        Assert.Equal("", Code(() => UaLib.UASig(Req(mt), [k])));
        Assert.Equal("UAArgument", Code(() => UaLib.WebAuthnChallenge(zp, digest)));
        Assert.Equal("", Code(() => UaLib.WebAuthnChallenge(mt, digest)));
        var r = Rows(UV("sign.json")["msig"]).First(x => !x!.AsObject().ContainsKey("refused"))!;
        var keys = new List<WalletKey>();
        int Pos(JsonNode x)
        {
            var kk = x["key"]!;
            keys.Add(Keep(W(S(kk["mnemonic"])).UAKey((ushort)I(kk["kind"]), (uint)I(kk["account"]), (uint)I(kk["index"]))));
            return keys.Count - 1;
        }
        var slots = new JsonArray();
        foreach (var sl in Rows(r["slots"]))
            if (sl!["members"] is JsonArray ms)
                slots.Add(new JsonObject { ["index"] = C(sl["index"]), ["members"] = new JsonArray(ms.Select(x => (JsonNode?)new JsonObject { ["index"] = C(x!["index"]), ["key"] = Pos(x) }).ToArray()) });
            else slots.Add(new JsonObject { ["index"] = C(sl["index"]), ["key"] = Pos(sl) });
        var m = new JsonObject { ["keyData"] = C(r["keyData"]), ["slots"] = slots };
        if (Has(r, "inner")) m["inner"] = C(r["inner"]);
        Assert.Equal("UAArgument", Code(() => UaLib.UASig(new JsonObject { ["purpose"] = Hx(zp), ["digest"] = C(r["digest"]), ["msig"] = C(m) }.ToJsonString(), keys)));
        Assert.Equal("", Code(() => UaLib.UASig(new JsonObject { ["purpose"] = C(r["purposeTag"]), ["digest"] = C(r["digest"]), ["msig"] = C(m) }.ToJsonString(), keys)));
    }

    [Fact]
    public void PaymentRows()
    {
        var p = UV("payment_request.json");
        Assert.Equal((4, 2), (Rows(p["rows"]).Count, Rows(p["kemRecords"]).Count));
        foreach (var r in Rows(p["rows"]))
        {
            var (st, got) = Free("poolPaymentRequestRecord", new JsonObject { ["record"] = C(r!["record"]) });
            Eq("request record", A(st, got!["hash"], got["digest"]), A("", r["hashStruct"], r["digest"]));
        }
        foreach (var r in Rows(p["kemRecords"]))
        {
            var rec = Merge(r!["record"]!, new JsonObject { ["kemPkHash"] = Hx(Kk(B(r["record"]!["kemPk"]))) });
            var (st, got) = Free("poolPaymentKemRecord", new JsonObject { ["record"] = rec });
            Eq("KEM record", A(st, got!["digest"]), A("", r["digest"]));
        }
        var s = UV("payment_request_state.json");
        var aK = Rows(Rows(Rows(D["seeds"])[0]!["versions"])[0]!["addresses"])[0]!["a"];
        var pk = Rows(Rows(D["paymentKem"])[0]!["versions"]);
        string[] hashes = [Hx(Kk(B(pk[0]!["kemPk"]))), Hx(Kk(B(pk[1]!["kemPk"])))];
        var sr = Rows(s["rows"]);
        Assert.Equal(23, sr.Count);
        foreach (var r in sr)
        {
            var body = Merge(Pick(r!, "words", "code", "payee", "seq", "agreed"), new JsonObject { ["chainUid"] = C(s["chainUid"]), ["token"] = C(s["token"]) });
            var (st, got) = Free("poolPublishedRequestCheck", body);
            Same(r["name"]!, st == "" ? "built" : st[2..], r["outcome"]);
            if (st == "")
            {
                var key = S(r["name"]).EndsWith("/B-record") ? 1 : 0;
                Eq(r["name"]!, got, new JsonObject { ["recipient"] = C(r["payee"]), ["kemVersion"] = 1, ["kemPkHash"] = hashes[key], ["k"] = 1, ["aK"] = C(aK) });
            }
            else Assert.Null(got);
        }
    }

    // --- the entry rows (the test-only library) ---

    static JsonObject Committed(JsonNode e)
    {
        var c = Pick(e, "circuitId", "w", "deliveryHash", "digest", "ctx", "proof");
        foreach (var k in new[] { "link", "sigma" })
            if (e[k] is JsonObject x) c[k] = Merge(x, new JsonObject { ["pok"] = C(x["pok"]!["bytes"]) });
        foreach (var k in new[] { "credit", "keyEpoch" })
            if (e.AsObject().ContainsKey(k)) c[k] = C(e[k]);
        return c;
    }

    [Fact]
    public void EntryRows()
    {
        (JsonNode, JsonNode) Pair(string f)
        {
            var (fix, ent) = (Rows(PV(f + "-fixture.json")["rows"])[0]!, Rows(PV(f + "-entries.json")["rows"])[0]!);
            Eq(f, fix["name"], ent["name"]);
            return (fix, ent);
        }
        var (fx, e) = (Rows(PV("entries-fixture.json")["rows"])[0]!, Rows(PV("entries.json")["rows"])[0]!);
        Eq("the deposit row", A(fx["name"], e["seed"]), A(e["name"], 100));
        var empty = new JsonObject { ["kemScheme"] = 0, ["kemCt"] = "0x", ["sealedNote"] = "0x", ["creatorMemo"] = "0x" };
        var got = Vok("depositHiddenRow", new JsonObject { ["row"] = C(fx), ["delivery"] = empty, ["seed"] = 100 });
        foreach (var k in new[] { "D", "statement", "memo", "transferProof", "label", "leaf", "entryRef", "depositor", "cCp", "depositProof" }) Eq(k, got[k], e[k]);
        Eq("D", got["D"], fx["D"]);
        var sg = e["sigma"]!;
        Eq("sigma", got["sigma"], Merge(Pick(sg, "a1", "a2", "zV", "zS", "zR0", "zR1"), new JsonObject { ["pok"] = C(sg["pok"]!["bytes"]) }));
        foreach (var f in new[] { "withdraw", "link", "hidden", "asp", "exclude", "integrated" })
        {
            var (fix, ent) = Pair(f);
            Eq(f, Vok("withdrawRow", new JsonObject { ["row"] = C(fix) }), Committed(ent));
        }
        foreach (var f in new[] { "ragequit", "exclude-ragequit" })
        {
            var (fix, ent) = Pair(f);
            var g = Vok("ragequitRow", new JsonObject { ["row"] = C(fix) });
            var (pub, fl) = (g["public"]!, g["fields"]!);
            Eq(f, A(g["circuitId"], pub[0], pub[4], pub[6], fl["nullifier"], fl["proof"], g["digest"]),
                A(ent["circuitId"], ent["leaf"], ent["nullifier"], ent["ctx"], ent["nullifier"], ent["proof"], ent["digest"]));
        }
    }

    // --- every page set of state.json (review C-10) ---

    [Fact]
    public void StateRead()
    {
        // ZAP-0079: every page set read at the pinned layout (namespaces.json zetherPool) and scanned by each handle its
        // expect names: the answer is the page set's expect (the notes the forge writer stored from the prover's sealed
        // notes, each nullifier the page set published), the counts asserted. Read page by page as the door takes a run
        // (one page of Page leaves and its records), each call handed the box the one before returned (controller call 1:
        // many_imports does not fit one command).
        const int Page = 100;
        var st = PV("state.json");
        var root = B(Vec("smartcontracts/evm/test/v2/layout/namespaces.json")["zetherPool"]!["root"]);
        byte[] Field(byte n) => [.. root[..31], n];
        static byte[] Be32(long i)
        {
            var b = new byte[32];
            BinaryPrimitives.WriteInt64BigEndian(b.AsSpan(24), i);
            return b;
        }
        byte[] At(int i, byte[] slot) => UA.Keccak256(Be32(i), slot);
        int sets = 0, handles = 0, notes = 0;
        foreach (var h in Rows(st["histories"]))
        {
            foreach (var ps in Rows(h!["pageSets"]))
            {
                var words = Rows(ps!["words"]).ToDictionary(w => S(w![0]), w => S(w![1]));
                var code = Rows(ps["code"]).ToDictionary(c => S(c![0]).ToLowerInvariant(), c => c![1]);
                byte[] WordOf(byte[] slot) => words.TryGetValue(Hx(slot), out var v) ? B(v) : new byte[32];
                var next = I(ps["nextIndex"]);
                var leaves = Enumerable.Range(0, next).Select(i => Hx(WordOf(At(i, Field(68))))).ToList();
                var records = new List<(long At, JsonNode? Code)>();
                for (var i = I(ps["deliveryFirst"]); i < I(ps["deliveryEnd"]); i++)
                {
                    var w = WordOf(At(i, Field(75)));
                    records.Add(((long)new BigInteger(w[28..], isUnsigned: true, isBigEndian: true), code[Hx(w[8..28])]));
                }
                foreach (var e in Rows(ps["expect"]))
                {
                    var ctx = $"{S(h["name"])}/{S(ps["name"])} {S(e!["seed"])} {S(e["ua"])}";
                    var s = Keep(W(S(e["seed"])).PoolSpend(B(e["ua"]), B(h["chainUid"]), B(h["token"])));
                    var got = new List<JsonNode>();
                    var kept = new JsonArray();
                    for (var start = 0; start < next; start += Page)
                    {
                        var d = new JsonArray(records.Where(r => r.At >= start && r.At < start + Page)
                            .Select(r => (JsonNode?)new JsonObject { ["leafIndex"] = r.At, ["code"] = C(r.Code) }).ToArray());
                        var page = new JsonArray(leaves.Skip(start).Take(Page).Select(x => (JsonNode?)x).ToArray());
                        var body = new JsonObject
                        {
                            ["versions"] = new JsonArray((JsonNode)1),
                            ["creator"] = C(h["creator"]),
                            ["entries"] = kept,
                            ["run"] = new JsonObject { ["start"] = start, ["pages"] = new JsonArray(page), ["nextIndex"] = next, ["deliveries"] = d },
                        };
                        var (st1, o) = Sp(s, "poolScan", body);
                        Eq($"{ctx} page {start}", A(st1, o?["stale"]), A("", new JsonArray()));
                        got.AddRange(Rows(o!["notes"]).Select(n => n!.DeepClone()));
                        kept = (JsonArray)C(o["kept"])!;
                    }
                    var want = Rows(e["notes"]);
                    Eq($"{ctx}: the notes", got.Count, want.Count);
                    for (var i = 0; i < Math.Min(got.Count, want.Count); i++)
                    {
                        var (n, x) = (got[i], want[i]!);
                        var g = new JsonObject
                        {
                            ["position"] = C(n["position"]),
                            ["v"] = C(n["v"]),
                            ["label"] = C(n["label"]),
                            ["k"] = C(n["k"]),
                            ["kemVersion"] = C(n["kemVersion"]),
                            ["passed"] = C(n["passed"]),
                            ["nullifier"] = x["nullifier"] is null ? null : C(n["nullifier"]),
                        };
                        Eq(ctx, g, x);
                    }
                    Eq($"{ctx}: one kept entry per note", kept.Count, got.Count);
                    handles++;
                    notes += want.Count;
                }
                sets++;
            }
        }
        Eq("counts", A(Rows(st["histories"]).Count, sets, handles, notes), A(19, 30, 126, 1061));
    }
}
