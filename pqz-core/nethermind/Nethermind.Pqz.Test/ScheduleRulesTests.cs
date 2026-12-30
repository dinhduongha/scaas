// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Logging;
using Nethermind.Serialization.Json;
using Nethermind.Specs.ChainSpecStyle;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>fndsa-precompile FP-4 and FP-13 (e) (the Merkle hash plan's Task 9b): keep, no rise and the genesis guard over
/// the whole schedule list at start-up (<see cref="PqzStartupCheck.Check"/>), whatever the head; the calibrated ML-DSA
/// prices at genesis.</summary>
public class ScheduleRulesTests
{
    private const ulong T1 = 1_000_000, T2 = 2_000_000, T3 = 3_000_000;

    /// <summary>The five PQ verify keys with two fixture values each (low, high; not prices), the three optional ones first.</summary>
    private static readonly (string Key, long Low, long High)[] Keys =
    [
        ("mldsa87Gas", 14_000, 14_001),
        ("fndsa512Gas", 211, 212),
        ("fndsa1024Gas", 223, 224),
        ("mldsa44Gas", 6_600, 6_601),
        ("mldsa65Gas", 9_100, 9_101),
    ];

    private static readonly string[] Optional = ["mldsa87Gas", "fndsa512Gas", "fndsa1024Gas"];

    private static JsonObject S(ulong ts, params (string Key, long V)[] keys)
    {
        JsonObject s = SpecTests.Schedule(ts);
        foreach (var (k, v) in keys) s[k] = v;
        return s;
    }

    /// <summary>The block tree head at start-up: none (a fresh database, the genesis), before the transition at
    /// <see cref="T2"/>, and past it (a restart whose head is beyond the transition).</summary>
    private static readonly (ulong? Head, string Name)[] Heads = [(null, "fresh database"), (T2 - 2, "head before T2"), (T2 + 5, "restart past T2")];

    /// <summary>The start-up checks of a chain spec with <paramref name="schedules"/> at <paramref name="head"/>; the
    /// expected library hash is the loaded library's own (its pin is Task 10's).</summary>
    private static string Start(ulong? head, params JsonObject[] schedules) => Start(SpecTests.WithPqz(schedules), head);

    private static string Start(ChainSpec cs, ulong? head = null) =>
        PqzStartupCheck.Check(cs, SpecTests.Provider(cs), new PqzPrecompileProvider(), head, head is null ? null : 7, SelfTest.LibrarySha256());

    private static string Refused(ulong? head, string at, params JsonObject[] schedules) =>
        Assert.Throws<ArgumentException>(() => Start(head, schedules), at)!.Message;

    [Test]
    public void Schedule_drops_activated_key_refused()
    {
        foreach (string k in Optional)
        {
            long v = Keys.First(x => x.Key == k).Low;
            foreach (var (head, name) in Heads)
            {
                Assert.That(Start(head, S(T1, (k, v)), S(T2, (k, v))), Does.StartWith("PQZ-START "), $"{k} kept, {name} (control)");
                Assert.That(Start(head, S(T1), S(T2, (k, v))), Does.StartWith("PQZ-START "), $"{k} first at T2, {name} (control)");
                string m = Refused(head, $"{k} dropped, {name}", S(T1, (k, v)), S(T2));
                Assert.That(m, Does.StartWith($"PQ_KEY_DROPPED {k} 0x{T2:x}:"), $"{k}, {name}");
            }
        }
    }

    /// <summary><c>mldsa44Gas</c> and <c>mldsa65Gas</c> are required fields: a later schedule without one is refused when
    /// the chain spec is deserialized, by the required-field failure, never <c>PQ_KEY_DROPPED</c>.</summary>
    [Test]
    public void Schedule_without_required_mldsa_key_refused()
    {
        Assert.That(Start(null, S(T1), S(T2)), Does.StartWith("PQZ-START "), "both present (control)");
        foreach (string k in new[] { "mldsa44Gas", "mldsa65Gas" })
        {
            JsonObject later = S(T2);
            later.Remove(k);
            Exception? e = Assert.Catch<Exception>(() => Start(null, S(T1), later), k);
            string m = e!.ToString();
            TestContext.Progress.WriteLine($"{k} missing: {e.GetType().Name}: {(e.InnerException ?? e).Message}");
            Assert.That(m, Does.Contain(k).IgnoreCase.And.Contain("required"), k);
            Assert.That(m, Does.Not.Contain("PQ_KEY_DROPPED"), k);
        }
    }

    [Test]
    public void Schedule_raises_activated_price_refused()
    {
        foreach (var (k, low, high) in Keys)
            foreach (var (head, name) in Heads)
            {
                Assert.That(Start(head, S(T1, (k, low)), S(T2, (k, low))), Does.StartWith("PQZ-START "), $"{k} equal, {name} (control)");
                string m = Refused(head, $"{k} raised, {name}", S(T1, (k, low)), S(T2, (k, high)));
                Assert.That(m, Does.StartWith($"PQ_PRICE_RAISED {k} 0x{T2:x} {low} {high}:"), $"{k}, {name}");
            }
    }

    [Test]
    public void Schedule_lower_price_accepted()
    {
        foreach (var (k, low, high) in Keys)
            foreach (var (head, name) in Heads)
                Assert.That(Start(head, S(T1, (k, high)), S(T2, (k, low))), Does.StartWith("PQZ-START "), $"{k} lowered, {name}");
    }

    /// <summary>The whole list, whatever the head: a break between the first two of three schedules (the last pair
    /// fine), and a break at the third with the head at genesis (a fresh database).</summary>
    [Test]
    public void Schedule_rule_broken_anywhere_refused()
    {
        (string k, long low, long high) = Keys[0];
        Assert.That(Start(null, S(T1, (k, high)), S(T2, (k, low)), S(T3, (k, low))), Does.StartWith("PQZ-START "), "kept, lowered (control)");
        foreach (var (head, name) in Heads)
        {
            string m = Refused(head, $"first pair raised, {name}", S(T1, (k, low)), S(T2, (k, high)), S(T3, (k, high)));
            Assert.That(m, Does.StartWith($"PQ_PRICE_RAISED {k} 0x{T2:x} "), name);
            m = Refused(head, $"first pair dropped, {name}", S(T1, (k, low)), S(T2), S(T3, (k, low)));
            Assert.That(m, Does.StartWith($"PQ_KEY_DROPPED {k} 0x{T2:x}:"), name);
        }
        string third = Refused(null, "the third raised, fresh database", S(T1, (k, low)), S(T2, (k, low)), S(T3, (k, high)));
        Assert.That(third, Does.StartWith($"PQ_PRICE_RAISED {k} 0x{T3:x} "));
        third = Refused(null, "the third dropped, fresh database", S(T1, (k, low)), S(T2, (k, low)), S(T3));
        Assert.That(third, Does.StartWith($"PQ_KEY_DROPPED {k} 0x{T3:x}:"));
    }

    /// <summary>CTR-PQZ-0052, 0053 (review B-1): the eight <c>fndsaMulti</c> rows (fixture values <c>100,000·k</c>, not
    /// prices) and <c>fndsaMultiSelftestGas</c>, the row <paramref name="k"/> moved by <paramref name="row"/> and the
    /// self-test price by <paramref name="selftest"/>.</summary>
    private static JsonObject M(ulong ts, int k = 0, long row = 0, long selftest = 0)
    {
        JsonObject s = S(ts);
        s["fndsaMulti"] = new JsonArray([.. MultiK.Select(x => (JsonNode)new JsonObject { ["k"] = x, ["gas"] = MultiRow(x) + (x == k ? row : 0) })]);
        s["fndsaMultiSelftestGas"] = MultiSelftest + selftest;
        return s;
    }

    private static readonly int[] MultiK = [3, 4, 5, 6, 7, 8, 9, 10];
    private const long MultiSelftest = 2_000;
    private static long MultiRow(int k) => 100_000L * k;

    [Test]
    public void FnDsaMulti_dropped_refused()
    {
        foreach (var (head, name) in Heads)
        {
            Assert.That(Start(head, M(T1), M(T2)), Does.StartWith("PQZ-START "), $"kept, {name} (control)");
            Assert.That(Start(head, S(T1), M(T2)), Does.StartWith("PQZ-START "), $"first at T2 (activation), {name} (control)");
            string m = Refused(head, $"dropped, {name}", M(T1), S(T2));
            Assert.That(m, Does.StartWith($"PQ_KEY_DROPPED fndsaMulti 0x{T2:x}:"), name);
        }
    }

    [Test]
    public void FnDsaMulti_raised_refused()
    {
        foreach (var (head, name) in Heads)
        {
            foreach (int k in MultiK)
            {
                long old = MultiRow(k);
                Assert.That(Start(head, M(T1), M(T2, k, -1)), Does.StartWith("PQZ-START "), $"row {k} lowered, {name} (control)");
                string m = Refused(head, $"row {k} raised, {name}", M(T1), M(T2, k, 1));
                Assert.That(m, Does.StartWith($"PQ_PRICE_RAISED fndsaMulti[k={k}] 0x{T2:x} {old} {old + 1}:"), $"row {k}, {name}");
            }
            Assert.That(Start(head, M(T1), M(T2, selftest: -1)), Does.StartWith("PQZ-START "), $"self-test price lowered, {name} (control)");
            string s = Refused(head, $"self-test price raised, {name}", M(T1), M(T2, selftest: 1));
            Assert.That(s, Does.StartWith($"PQ_PRICE_RAISED fndsaMultiSelftestGas 0x{T2:x} {MultiSelftest} {MultiSelftest + 1}:"), name);
        }
    }

    /// <summary>Three schedules, the break between the second and the third, the head past it: named with the third's
    /// timestamp.</summary>
    [Test]
    public void FnDsaMulti_broken_at_the_third_refused()
    {
        const ulong past = T3 + 5;
        Assert.That(Start(past, S(T1), M(T2), M(T3, 5, -1)), Does.StartWith("PQZ-START "), "activated, kept, lowered (control)");
        string m = Refused(past, "the third dropped", M(T1), M(T2), S(T3));
        Assert.That(m, Does.StartWith($"PQ_KEY_DROPPED fndsaMulti 0x{T3:x}:"));
        m = Refused(past, "the third raised", M(T1), M(T2), M(T3, 9, 1));
        Assert.That(m, Does.StartWith($"PQ_PRICE_RAISED fndsaMulti[k=9] 0x{T3:x} {MultiRow(9)} {MultiRow(9) + 1}:"));
    }

    /// <summary>Spec §9 item 21 (plan Task 20): <c>fndsaMulti[k=10]</c> at 8,000,000, the test fixtures' placeholder, in
    /// any schedule of the list (the last, or one before it), refuses the start by name, whatever the head; the list
    /// parses (a test can load a fixture that holds it). Control: 7,999,999 starts.</summary>
    [Test]
    public void FnDsaMulti_placeholder_row_refused_at_start()
    {
        long mark = PqzChainSpecEngineParameters.PlaceholderRow;
        Assert.That(mark, Is.EqualTo(8_000_000));
        long d10 = mark - MultiRow(10);
        Assert.DoesNotThrow(() => SpecTests.Provider(SpecTests.WithPqz(M(T1, 10, d10))).GetSpec(new Nethermind.Core.Specs.ForkActivation(10, T1 + 1)), "the marked list parses");
        foreach (var (head, name) in Heads)
        {
            Assert.That(Start(head, M(T1, 10, d10 - 1)), Does.StartWith("PQZ-START "), $"7,999,999, {name} (control)");
            Assert.That(Start(head, M(T1, 10, d10 - 1), M(T2, 10, d10 - 2)), Does.StartWith("PQZ-START "), $"7,999,999 then 7,999,998, {name} (control)");
            string m = Refused(head, $"the last, {name}", M(T1, 10, d10));
            Assert.That(m, Does.StartWith($"PQ_PLACEHOLDER_ROW fndsaMulti[k=10] 0x{T1:x}:"), name);
            m = Refused(head, $"not the last, {name}", M(T1, 10, d10), M(T2, 10, d10 - 1));
            Assert.That(m, Does.StartWith($"PQ_PLACEHOLDER_ROW fndsaMulti[k=10] 0x{T1:x}:"), name);
        }
    }

    /// <summary>FP-4's genesis guard at start-up: an allocation at a Falcon address (as at the ML-DSA ones) is refused.</summary>
    [Test]
    public void Genesis_alloc_at_falcon_address_refused()
    {
        Assert.That(Start(null, S(T1)), Does.StartWith("PQZ-START "), "no allocation there (control)");
        foreach (Address a in new[] { PqzAddresses.FnDsa512, PqzAddresses.FnDsa1024, PqzAddresses.MlDsa87 })
        {
            ChainSpec cs = SpecTests.Load(g =>
            {
                g["accounts"]![a.ToString()] = new JsonObject { ["balance"] = "0x1" };
                g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray(S(T1)) };
            });
            InvalidOperationException? e = Assert.Throws<InvalidOperationException>(() => Start(cs), a.ToString());
            Assert.That(e!.Message, Is.EqualTo($"PQ_ALLOC_RESERVED {a}"), a.ToString());
        }
    }

    /// <summary>The committed SCaaS testnet chain spec (the default set's, <c>chain/engine-pqz.json</c>'s schedules) starts on a
    /// fresh database and on a restart past its last transition. Control: the same file with <c>mldsa44Gas</c> of its second
    /// schedule one above the first's is refused by name at both.</summary>
    [Test]
    public void Scaas_testnet_chainspec_starts()
    {
        if (Repo.Set != "n2304-kmax4096") Assert.Ignore("scaas-testnet/genesis.json is the default set's");
        JsonObject g = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", "scaas-testnet", "genesis.json")))!.AsObject();
        ChainSpec Spec() => new ChainSpecLoader(new EthereumJsonSerializer(), LimboLogs.Instance).Load(new MemoryStream(Encoding.UTF8.GetBytes(g.ToJsonString())));
        JsonArray sch = g["engine"]!["Pqz"]!["schedules"]!.AsArray();
        ulong?[] heads = [null, Convert.ToUInt64((string)sch[^1]!["timestamp"]!, 16) + 100];
        foreach (ulong? head in heads)
            Assert.That(Start(Spec(), head), Does.StartWith("PQZ-START "), $"head {head}");
        long low = (long)sch[0]!["mldsa44Gas"]!;
        sch[1]!["mldsa44Gas"] = low + 1;
        foreach (ulong? head in heads)
        {
            ArgumentException? e = Assert.Throws<ArgumentException>(() => Start(Spec(), head), $"raised, head {head}");
            Assert.That(e!.Message, Does.StartWith($"PQ_PRICE_RAISED mldsa44Gas {(string)sch[1]!["timestamp"]!} {low} {low + 1}"), $"head {head}");
        }
    }

    private sealed class Lines : InterfaceLogger
    {
        public readonly System.Collections.Generic.List<string> Said = [];
        public void Info(string text) => Said.Add("INFO " + text);
        public void Warn(string text) => Said.Add("WARN " + text);
        public void Debug(string text) => Said.Add("DEBUG " + text);
        public void Trace(string text) => Said.Add("TRACE " + text);
        public void Error(string text, Exception? ex = null) => Said.Add("ERROR " + text);
        public bool IsInfo => true;
        public bool IsWarn => true;
        public bool IsDebug => true;
        public bool IsTrace => true;
        public bool IsError => true;
    }

    /// <summary>A node that starts on rows marked <c>provisional</c> says so in one warning naming each of them, in every
    /// schedule and whatever the chain id; without a mark it warns of nothing (controller call 2026-12-30).</summary>
    [TestCase("0x58fb")]
    [TestCase("0x58f9")]
    [TestCase("0x1")]
    public void Provisional_rows_are_named_in_one_warning(string chainId)
    {
        string[] Said(params JsonObject[] schedules)
        {
            ChainSpec cs = SpecTests.Load(g =>
            {
                g["params"]!["chainId"] = chainId;
                g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray([.. schedules]) };
            });
            Lines log = new();
            PqzStartupCheck.Report(Start(cs), cs.EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>(), new ILogger(log));
            return [.. log.Said];
        }
        string[] clean = Said(S(T1), S(T2));
        Assert.That(clean, Has.Length.EqualTo(1));
        Assert.That(clean[0], Does.StartWith("INFO PQZ-START "));
        JsonObject a = S(T1), b = S(T2);
        JsonNode x = a["pqz"]![0]!, y = b["pqz"]!.AsArray().First(r => (int)r!["op"]! == PqzSchedule.OpMulti)!;
        x["provisional"] = "a rule";
        y["provisional"] = "a rule";
        string[] said = Said(a, b);
        Assert.That(said, Has.Length.EqualTo(2), "one warning");
        static string Id(JsonNode r) => ((string)r["id"]!)[2..10];
        Assert.That(said[1], Is.EqualTo($"WARN PQZ-WARN 2 rows with a provisional price, not a measured one (schedule: row): "
            + $"{T1}: op {x["op"]} id {Id(x)} stmtLen {x["stmtLen"]} gas {x["gas"]}; "
            + $"{T2}: op 7 id {Id(y)} stmtLen {y["stmtLen"]} legs {y["legs"]} auditorOn {y["auditorOn"]} gas {y["gas"]}"));
    }

    /// <summary>FP-4 "Where the calibrated prices enter": the genesis schedule (0x0) of <c>chain/engine-pqz.json</c> and of
    /// the four provisional files carries the calibrated ML-DSA prices (2026-11-15, raised 2026-12-13 by CTR-PQZ-0011 calibration-raise) and no Falcon key.</summary>
    [Test]
    public void Engine_pqz_genesis_carries_calibrated_mldsa()
    {
        Assert.That((MlDsa.Calibrated44Gas, MlDsa.Calibrated65Gas, MlDsa.Calibrated87Gas), Is.EqualTo((111_712L, 151_712L, 203_712L)), "the plugin's constants");
        string[] files = ["engine-pqz.json", .. new[] { "n2048", "n2304", "n2560", "n2816" }.Select(n => $"engine-pqz-provisional-{n}.json")];
        foreach (string f in files)
        {
            JsonObject s0 = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", f)))!["schedules"]![0]!.AsObject();
            Assert.That((string)s0["timestamp"]!, Is.EqualTo("0x0"), f);
            Assert.That(((long?)s0["mldsa44Gas"], (long?)s0["mldsa65Gas"], (long?)s0["mldsa87Gas"]), Is.EqualTo(((long?)111_712L, (long?)151_712L, (long?)203_712L)), f);
            Assert.That(s0.ContainsKey("fndsa512Gas") || s0.ContainsKey("fndsa1024Gas"), Is.False, f + ": no Falcon key before the owner's calibration");
        }
    }
}
