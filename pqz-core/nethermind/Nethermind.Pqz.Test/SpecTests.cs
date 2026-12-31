using System;
using System.Collections.Frozen;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Logging;
using Nethermind.Serialization.Json;
using Nethermind.Specs.ChainSpecStyle;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>P6f Task 1: the chainspec section (D2), the release spec and both providers (D1, R2).</summary>
public class SpecTests
{
    private const ulong T1 = 1_000_000, T2 = 2_000_000;

    public static JsonObject Schedule(ulong ts, long selftestGas = 1000) => new()
    {
        ["timestamp"] = "0x" + ts.ToString("x"),
        ["pqz"] = Corpus.ScheduleRows(),
        ["selftestGas"] = selftestGas,
        ["mldsa44Gas"] = 6500,
        ["mldsa65Gas"] = 9000,
    };

    public static ChainSpec Load(Action<JsonObject>? edit = null)
    {
        JsonObject g = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "chainspecs", "genesis-scaas-testnet.json")))!.AsObject();
        edit?.Invoke(g);
        return new ChainSpecLoader(new EthereumJsonSerializer(), LimboLogs.Instance).Load(new MemoryStream(Encoding.UTF8.GetBytes(g.ToJsonString())));
    }

    public static ChainSpec WithPqz(params JsonObject[] schedules) =>
        Load(g => g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray(schedules.Select(s => (JsonNode)s).ToArray()) });

    public static ISpecProvider Provider(ChainSpec cs) => new PqzChainSpecBasedSpecProvider(cs, LimboLogs.Instance);

    private static FrozenSet<AddressAsKey> Set(ISpecProvider p, ulong ts) => p.GetSpec(new ForkActivation(10_000, ts)).Precompiles;

    private static readonly AddressAsKey[] Three = [PqzAddresses.Pqz, PqzAddresses.MlDsa44, PqzAddresses.MlDsa65];

    [Test]
    public void Before_T_stock_set_from_T_three_more()
    {
        ISpecProvider stock = new ChainSpecBasedSpecProvider(Load(), LimboLogs.Instance);
        ISpecProvider pqz = Provider(WithPqz(Schedule(T1)));
        Assert.That(Set(pqz, T1 - 1).SetEquals(Set(stock, T1 - 1)), "before T: the stock set");
        Assert.That(Set(pqz, 0).SetEquals(Set(stock, 0)), "genesis: the stock set");
        foreach (ulong ts in new[] { T1, T1 + 1, T2 * 10 })
        {
            FrozenSet<AddressAsKey> s = Set(pqz, ts);
            Assert.That(s.Except(Set(stock, ts)).OrderBy(a => a.Value.ToString()), Is.EqualTo(Three.OrderBy(a => a.Value.ToString())), $"at {ts}");
            Assert.That(Set(stock, ts).All(s.Contains));
        }
        Assert.That(PqzReleaseSpec.ScheduleOf(pqz.GetSpec(new ForkActivation(10_000, T1 - 1))), Is.Null);
        Assert.That(PqzReleaseSpec.ScheduleOf(pqz.GetSpec(new ForkActivation(10_000, T1)))!.Timestamp, Is.EqualTo(T1));
    }

    /// <summary>CTR-UA-0039 Q4 (owner 2026-11-04): <c>mldsa87Gas</c> is optional per schedule; <c>MLDSA87</c> joins the set from
    /// the first schedule that carries it, so a chainspec written before the key still parses and keeps its three.</summary>
    [Test]
    public void Mldsa87_joins_with_the_schedule_that_carries_its_key()
    {
        ISpecProvider p = Provider(WithPqz(Schedule(T1), With(Schedule(T2), "mldsa87Gas", MlDsa.Calibrated87Gas)));
        Assert.That(Set(p, T1).Contains(PqzAddresses.MlDsa87), Is.False, "a schedule without the key");
        Assert.That(Three.All(Set(p, T1).Contains));
        Assert.That(Set(p, T2).Contains(PqzAddresses.MlDsa87), "from the schedule with the key");
        Assert.That(p.GetSpec(new ForkActivation(10_000, T2)).IsPrecompile(PqzAddresses.MlDsa87));
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(10_000, T2)))!.MlDsa87Gas, Is.EqualTo(MlDsa.Calibrated87Gas));
        Assert.That(new PqzPrecompileProvider().GetPrecompiles().ContainsKey(PqzAddresses.MlDsa87), "the provider knows it");
    }

    [Test]
    public void Genesis_activation_from_block_0()
    {
        // a new chain (the SCaaS testnet reset, owner 2026-10-15): the schedule at the genesis timestamp is active in
        // every block, genesis included; not a fork transition
        ISpecProvider stock = new ChainSpecBasedSpecProvider(Load(), LimboLogs.Instance);
        ISpecProvider p = Provider(WithPqz(Schedule(0)));
        foreach (var (b, ts) in new[] { (0UL, 0UL), (1UL, 5UL), (10_000UL, T1) })
        {
            FrozenSet<AddressAsKey> s = Set(p, ts);
            Assert.That(s.Except(Set(stock, ts)).Count(), Is.EqualTo(3), $"block {b}");
            Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(b, ts))), Is.Not.Null);
        }
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GenesisSpec), Is.Not.Null, "genesis spec");
        Assert.That(p.TransitionActivations.Select(a => a.Timestamp), Does.Not.Contain((ulong?)0));
    }

    /// <summary>Review 3w T-38: a new chain whose genesis timestamp T0 &gt; 0 with its first schedule at T0: active from
    /// block 0, and T0 is no fork transition (EIP-2124); a later schedule still is one.</summary>
    [Test]
    public void A_schedule_at_a_nonzero_genesis_timestamp_is_no_transition()
    {
        const ulong T0 = 500_000;
        ISpecProvider p = Provider(Load(g =>
        {
            g["genesis"]!["timestamp"] = "0x" + T0.ToString("x");
            g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray(Schedule(T0, 1000), Schedule(T1, 2000)) };
        }));
        ulong?[] ts = p.TransitionActivations.Select(a => a.Timestamp).ToArray();
        Assert.That(ts, Does.Not.Contain((ulong?)T0), "the genesis schedule is no fork");
        Assert.That(ts, Does.Contain((ulong?)T1), "a later schedule is");
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GenesisSpec)?.SelftestGas, Is.EqualTo(1000), "genesis spec");
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(1, T0 + 1)))?.SelftestGas, Is.EqualTo(1000));
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(2, T1)))?.SelftestGas, Is.EqualTo(2000));
    }

    [Test]
    public void Two_schedules_switch_at_the_second_timestamp_and_are_fork_transitions()
    {
        ISpecProvider p = Provider(WithPqz(Schedule(T1, 1000), Schedule(T2, 2000)));
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(1, T2 - 1)))!.SelftestGas, Is.EqualTo(1000));
        Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(1, T2)))!.SelftestGas, Is.EqualTo(2000));
        ulong?[] ts = p.TransitionActivations.Select(a => a.Timestamp).ToArray();
        Assert.That(ts, Does.Contain(T1).And.Contain(T2), "fork-id transitions include every schedule timestamp");
    }

    /// <summary>Review W-D (2026-10-19): a release spec built for a block-number transition keeps the PQZ schedule.
    /// Nethermind 1.39.0's <c>ChainSpecBasedSpecProvider.CreateTransitions</c> builds every block-number release with
    /// the genesis timestamp (never null) and every timestamp release at the last block transition;
    /// <c>SpecProviderBase.GetSpec</c> searches the timestamp releases by timestamp alone from the first timestamp
    /// transition on. The test genesis has <c>maxCodeSizeTransition</c> 6432 (a block-number transition reached
    /// after <see cref="T1"/> here) and no other transition above 0.</summary>
    [Test]
    public void A_block_number_transition_keeps_the_schedule()
    {
        const ulong B = 6432;
        Assert.That(Load().Parameters.MaxCodeSizeTransition, Is.EqualTo(B), "the test genesis' block-number transition");
        // (block, timestamp, schedule's selftestGas or null, EIP-170 on = the release of block B or later)
        (ulong b, ulong ts, long? gas, bool eip170)[] genesisAndT1 =
        [
            (0, 0, 1000, false), (1, 5, 1000, false), (B - 1, T1 - 1, 1000, false), (B, T1 - 1, 1000, true), (B + 1, T1 - 1, 1000, true),
            (1, T1, 2000, true), (B - 1, T1, 2000, true), (B, T1, 2000, true), (B + 100, T1 + 100, 2000, true),
        ];
        (ulong b, ulong ts, long? gas, bool eip170)[] onlyT1 =
        [
            (0, 0, null, false), (B - 1, T1 - 1, null, false), (B, T1 - 1, null, true), (B + 1, T1 - 1, null, true),
            (1, T1, 2000, true), (B - 1, T1, 2000, true), (B, T1, 2000, true), (B + 100, T1 + 100, 2000, true),
        ];
        ISpecProvider stock = new ChainSpecBasedSpecProvider(Load(), LimboLogs.Instance);
        foreach (var (name, p, cases) in new[]
                 {
                     ("genesis schedule + T1", Provider(WithPqz(Schedule(0, 1000), Schedule(T1, 2000))), genesisAndT1),
                     ("T1 only", Provider(WithPqz(Schedule(T1, 2000))), onlyT1),
                 })
        {
            foreach (var (b, ts, gas, eip170) in cases)
            {
                string at = $"{name}: block {b} timestamp {ts}";
                IReleaseSpec spec = p.GetSpec(new ForkActivation(b, ts));
                Assert.That(spec.IsEip170Enabled, Is.EqualTo(eip170), at + ": the release of the block-number transition");
                Assert.That(PqzReleaseSpec.ScheduleOf(spec)?.SelftestGas, Is.EqualTo(gas), at + ": schedule");
                FrozenSet<AddressAsKey> extra = spec.Precompiles.Except(stock.GetSpec(new ForkActivation(b, ts)).Precompiles).ToFrozenSet();
                Assert.That(extra.SetEquals(gas is null ? [] : Three), at + ": the three addresses iff a schedule");
            }
            // a lookup by block number alone (no timestamp) is the block-number release: the genesis schedule or none
            Assert.That(PqzReleaseSpec.ScheduleOf(p.GetSpec(new ForkActivation(B)))?.SelftestGas, Is.EqualTo(cases[0].gas), name + ": block B alone");
            Assert.That(p.TransitionActivations, Does.Contain(new ForkActivation(B)).And.Contain(new ForkActivation(B, T1)), name + ": both transitions");
        }
    }

    [Test]
    public void The_schedule_is_found_through_a_decorator()
    {
        IReleaseSpec spec = Provider(WithPqz(Schedule(T1))).GetSpec(new ForkActivation(1, T1));
        IReleaseSpec wrapped = new ReleaseSpecDecorator(spec);
        Assert.That(PqzReleaseSpec.ScheduleOf(wrapped), Is.SameAs(PqzReleaseSpec.ScheduleOf(spec)));
    }

    /// <summary>Nethermind 2.2.0: <c>IsPrecompile</c> (what the VM, the gas policy and the code-info repositories ask)
    /// finds the three <c>0x…5caa0f01 / 0012 / 0013</c> addresses from T on, directly and through a decorator, and keeps the
    /// stock ones: Nethermind's own lookup (a number of 64 or more is looked up in the set) with no override in
    /// <see cref="PqzReleaseSpec"/> (review 3w T-21).</summary>
    [Test]
    public void IsPrecompile_finds_the_three_from_T()
    {
        ISpecProvider p = Provider(WithPqz(Schedule(T1)));
        IReleaseSpec before = p.GetSpec(new ForkActivation(1, T1 - 1)), after = p.GetSpec(new ForkActivation(1, T1));
        foreach (AddressAsKey a in Three)
        {
            Assert.That(before.IsPrecompile(a), Is.False, $"{a.Value} before T");
            Assert.That(after.IsPrecompile(a), Is.True, $"{a.Value} from T");
            Assert.That(((IReleaseSpec)new ReleaseSpecDecorator(after)).IsPrecompile(a), Is.True, $"{a.Value} through a decorator");
        }
        foreach (IReleaseSpec s in new[] { before, after })
        {
            Assert.That(s.IsPrecompile(Nethermind.Core.Precompiles.PrecompiledAddresses.ECRecover), Is.True);
            Assert.That(s.IsPrecompile(new Address("0x5caa500000000000000000000000000000000f02")), Is.False);
        }
    }

    private static JsonObject Without(JsonObject s, string key) { s.Remove(key); return s; }

    private static JsonObject With(JsonObject s, string key, JsonNode v) { s[key] = v; return s; }

    public static readonly (string, Func<ChainSpec>)[] Bad =
    [
        ("unknown key in a schedule", () => WithPqz(With(Schedule(T1), "mldsa88Gas", 1))),
        ("mldsa87Gas below EIP-8355", () => WithPqz(With(Schedule(T1), "mldsa87Gas", 13_499))),
        ("unknown key at the top", () => Load(g => g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray(Schedule(T1)), ["x"] = 1 })),
        ("unknown key in a row", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 1, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 83072, ["gas"] = 1, ["x"] = 1 })))),
        ("missing selftestGas", () => WithPqz(Without(Schedule(T1), "selftestGas"))),
        ("missing timestamp", () => WithPqz(Without(Schedule(T1), "timestamp"))),
        ("missing pqz", () => WithPqz(Without(Schedule(T1), "pqz"))),
        ("missing schedules", () => Load(g => g["engine"]!["Pqz"] = new JsonObject())),
        ("no schedules", () => WithPqz()),
        ("empty rows", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray()))),
        ("unsorted", () => WithPqz(Schedule(T2), Schedule(T1))),
        ("duplicate timestamp", () => WithPqz(Schedule(T1), Schedule(T1))),
        ("timestamp before genesis", () => Load(g =>
        {
            g["genesis"]!["timestamp"] = "0x10";
            g["engine"]!["Pqz"] = new JsonObject { ["schedules"] = new JsonArray(Schedule(5)) };
        })),
        ("duplicate row", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(Corpus.ScheduleRows()[0]!.DeepClone(), Corpus.ScheduleRows()[0]!.DeepClone())))),
        ("op 6 row", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 6, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 0, ["gas"] = 1 })))),
        ("id of 31 bytes", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 1, ["id"] = "0x" + Corpus.Ids["pqzl"][2..], ["stmtLen"] = 1, ["gas"] = 1 })))),
        ("op 7 row without legs / auditorOn", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 7, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 83072, ["gas"] = 1 })))),
        ("op 7 row with auditorOn 2", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 7, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 83072, ["gas"] = 1, ["legs"] = 1, ["auditorOn"] = 2 })))),
        ("op 7 row with legs 0", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 7, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 83072, ["gas"] = 1, ["legs"] = 0, ["auditorOn"] = 1 })))),
        ("op 1 row with legs", () => WithPqz(With(Schedule(T1), "pqz", new JsonArray(new JsonObject { ["op"] = 1, ["id"] = "0x" + Corpus.Ids["pqzl"], ["stmtLen"] = 83072, ["gas"] = 1, ["legs"] = 1, ["auditorOn"] = 1 })))),
        ("mldsa44Gas below EIP-8355", () => WithPqz(With(Schedule(T1), "mldsa44Gas", 6499))),
        ("mldsa65Gas below EIP-8355", () => WithPqz(With(Schedule(T1), "mldsa65Gas", 8999))),
    ];

    [TestCaseSource(nameof(Bad))]
    public void Strict_section_is_a_start_up_error((string name, Func<ChainSpec> make) c)
    {
        Exception? e = Assert.Catch<Exception>(() => Provider(c.make()), c.name);
        string m = e!.ToString();
        TestContext.Progress.WriteLine($"{c.name}: {e.GetType().Name}: {(e.InnerException ?? e).Message}");
        Assert.That(m, Does.Not.Contain("Could not load file").And.Not.Contain("No seal engine"), "fails for the section, not for the test set-up");
    }

    /// <summary>Review R4-C3: the schedule in force at the next block (head + 1) and every later one carry only the
    /// library's ids (compiled in, <see cref="PqzSetIds"/> = gen_set.py's set.json); a schedule the node never executes
    /// again may keep another.</summary>
    [Test]
    public void Schedule_ids_are_the_library_ids_from_the_current_schedule_on()
    {
        JsonObject st = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "params", "sets", Repo.Set, "set.json")))!.AsObject();
        Assert.That(PqzSetIds.PqzlId, Is.EqualTo((string)st["pqzl_id"]!), "compiled-in PQZL id = set.json");
        Assert.That(PqzSetIds.PqzhId, Is.EqualTo((string?)st["pqzh_id"] ?? ""), "compiled-in PQZH id = set.json (empty: no PQZH)");
        Assert.That(Corpus.Ids["pqzl"], Is.EqualTo(PqzSetIds.PqzlId), "the corpus' honest PQZL id");
        string[] lib = LibraryIds;
        JsonObject Foreign(ulong ts)
        {
            JsonObject s = Schedule(ts);
            JsonArray rows = s["pqz"]!.AsArray();
            rows[0]!["id"] = "0x" + Convert.ToHexStringLower(new byte[32]).Remove(0, 2) + "01"; // not a library id
            return s;
        }
        PqzChainSpecEngineParameters P(params JsonObject[] s) =>
            WithPqz(s).EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();
        // head semantics (owner 2026-10-26, review of fix part b I-1): the schedule in force at head + 1 and every later one
        Assert.DoesNotThrow(() => P(Schedule(T1)).CheckIds(T1, lib));
        Assert.DoesNotThrow(() => P(Foreign(T1), Schedule(T2)).CheckIds(T2 - 1, lib), "head T2 - 1: the next block is at T2 or later, S2 only");
        Exception? e = Assert.Throws<ArgumentException>(() => P(Foreign(T1), Schedule(T2)).CheckIds(T2 - 2, lib), "head T2 - 2: the next block may be before T2, under the foreign S1");
        Assert.That(e!.Message, Does.Contain($"schedule {T1}: row op"));
        Assert.DoesNotThrow(() => P(Foreign(T1), Schedule(T2)).CheckIds(T2 + 5, lib), "head past T2: the foreign S1 is never executed again");
        Assert.Throws<ArgumentException>(() => P(Foreign(T1), Schedule(T2)).CheckIds(T1, lib), "a fresh database (head = genesis T1) would execute S1");
        e = Assert.Throws<ArgumentException>(() => P(Foreign(T1)).CheckIds(T1 + 5, lib), "in force");
        Assert.That(e!.Message, Does.Contain("is not the library's"));
        Assert.Throws<ArgumentException>(() => P(Schedule(T1), Foreign(T2)).CheckIds(T1, lib), "a later schedule");
        Assert.Throws<ArgumentException>(() => P(Foreign(T1)).CheckIds(T1 - 1, lib), "head T1 - 1: S1 in force at the next block");
        Assert.Throws<ArgumentException>(() => P(Foreign(T1)).CheckIds(T1 - 2, lib), "every schedule still ahead");
        Assert.Throws<ArgumentException>(() => P(Schedule(T1)).CheckIds(T1, [PqzSetIds.PqzlId[..62] + "00"]), "another library");
    }

    /// <summary>Review 3w-delta U3h-1: the supplied provisional schedule of this build's set
    /// (<c>chain/engine-pqz-provisional-&lt;n…&gt;.json</c>, provisional-rows.py) passes the start-up id check of a fresh
    /// chain (head = genesis 0), so the node it configures starts. <c>run-tests.sh</c> with <c>PQZ_TEST_FILTER</c> runs it
    /// at every set (one plugin build per set).</summary>
    [Test]
    public void Provisional_schedule_of_this_set_passes_the_id_check()
    {
        string f = Repo.Path_("pqz-core", "nethermind", "chain", $"engine-pqz-provisional-{Repo.Set.Split('-')[0]}.json");
        JsonObject sched = JsonNode.Parse(File.ReadAllText(f))!.AsObject();
        PqzChainSpecEngineParameters p = Load(g => g["engine"]!["Pqz"] = sched).EngineChainSpecParametersProvider
            .GetChainSpecParameters<PqzChainSpecEngineParameters>();
        string[] lib = LibraryIds;
        Assert.That(p.Schedules.Sum(s => s.Pqz.Count), Is.GreaterThan(0), f);
        Assert.DoesNotThrow(() => p.CheckIds(0, lib), f);
    }

    /// <summary>3zh Fable F-9: <c>chain/engine-pqz.json</c> (the default set's installed schedules, written by the reset
    /// step or <c>add-schedule.py</c>, never by a calibration pass) passes the start-up id check with the library's ids,
    /// the PQZL, the PQZH and both pool ids (the Merkle hash plan's Task 13: its pool schedule carries the pool ids); the
    /// <c>Foreign</c> fixture stays the unknown-id refusal.</summary>
    [Test]
    public void Engine_pqz_json_passes_the_id_check_or_is_refused_by_name()
    {
        if (Repo.Set != "n2304-kmax4096") Assert.Ignore("engine-pqz.json is the default set's");
        JsonObject sched = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", "engine-pqz.json")))!.AsObject();
        PqzChainSpecEngineParameters p = Load(g => g["engine"]!["Pqz"] = sched).EngineChainSpecParametersProvider
            .GetChainSpecParameters<PqzChainSpecEngineParameters>();
        Assert.DoesNotThrow(() => p.CheckIds(0, [.. LibraryIds, .. PoolIdGroups.SelectMany(g => g)]));
    }

    /// <summary>fndsa-precompile FP-4 "Where the calibrated prices enter": the three ML-DSA changes of the genesis schedule
    /// (the calibrated figures, raised 2026-12-13 by CTR-PQZ-0011 calibration-raise) against the archived reset-5 schedule 0,
    /// and <c>selftestGas</c>, the smallest row after the raise of <see cref="RaisedRows"/> (D6).</summary>
    private static readonly (string Key, long? Old, long New)[] GenesisMlDsa =
        [("mldsa44Gas", 49_000, 111_712), ("mldsa65Gas", 68_000, 151_712), ("mldsa87Gas", null, 203_712), ("selftestGas", 2_012_000, 2_232_000)];

    /// <summary>CTR-PQZ-0011 calibration-raise (owner 2026-12-13): the ops 1 to 7 rows of the genesis schedule raised from the
    /// archived reset-5 price to the figure of the quiet-host passes 3 and 4 (<c>runs/2026-12-13-t30-calib.md</c> §12):
    /// (op, id prefix, stmtLen, legs, auditorOn, old, new). The two PQZL rows of op 1 rose again, 3,552,000 and 3,888,000 to
    /// the figures of the two passes of 2026-12-26 (<c>runs/2026-12-26-calib-taxcal-n2304-kmax4096-pass{1,2}-op16.txt</c>),
    /// the two rows of op 5, 3,748,000 and 2,797,000, to those of 2026-12-31 (<c>runs/2026-12-31-calib-aud2cal-n2304-kmax4096-pass{1,2}-aud2.txt</c>).
    /// Every other row keeps the archive's price.</summary>
    private static readonly (int Op, string Id, int StmtLen, int? Legs, int? AuditorOn, long Old, long New)[] RaisedRows =
    [
        (1, "13c3adfc", 74752, null, null, 4_598_000, 5_445_000),
        (1, "13c3adfc", 93312, null, null, 5_492_000, 5_521_000),
        (1, "9c2af7b3", 74752, null, null, 3_143_000, 4_019_000),
        (1, "9c2af7b3", 93312, null, null, 3_302_000, 4_716_000),
        (2, "13c3adfc", 56192, null, null, 4_303_000, 4_463_000),
        (2, "9c2af7b3", 56192, null, null, 3_335_000, 3_502_000),
        (3, "13c3adfc", 18528, null, null, 3_313_000, 3_546_000),
        (3, "9c2af7b3", 18528, null, null, 2_093_000, 2_232_000),
        (4, "9c2af7b3", 37280, null, null, 2_438_000, 2_458_000),
        (5, "13c3adfc", 37280, null, null, 3_525_000, 3_755_000),
        (5, "9c2af7b3", 37280, null, null, 2_012_000, 2_974_000),
        (7, "13c3adfc", 93312, 1, 1, 4_745_000, 4_792_000),
        (7, "13c3adfc", 130432, 4, 0, 5_344_000, 5_907_000),
        (7, "13c3adfc", 167808, 4, 1, 6_075_000, 7_621_000),
        (7, "9c2af7b3", 74752, 1, 0, 3_246_000, 4_013_000),
        (7, "9c2af7b3", 93312, 1, 1, 3_171_000, 4_190_000),
        (7, "9c2af7b3", 93312, 2, 0, 3_205_000, 3_727_000),
        (7, "9c2af7b3", 112000, 2, 1, 3_376_000, 4_477_000),
        (7, "9c2af7b3", 130432, 4, 0, 3_436_000, 3_958_000),
        (7, "9c2af7b3", 167808, 4, 1, 5_035_000, 5_864_000),
        (7, "9c2af7b3", 260992, 8, 1, 8_030_000, 8_838_000)
    ];

    /// <summary>The fields other than <c>pqz</c> in which <paramref name="now"/> differs from <paramref name="archive"/>
    /// with exactly the four <see cref="GenesisMlDsa"/> changes applied (an archive that does not hold their old values
    /// is named too).</summary>
    public static string[] FirstScheduleMismatches(JsonObject now, JsonObject archive)
    {
        JsonObject want = archive.DeepClone().AsObject(), got = now.DeepClone().AsObject();
        want.Remove("pqz");
        got.Remove("pqz");
        System.Collections.Generic.List<string> bad = [];
        foreach (var (k, old, @new) in GenesisMlDsa)
        {
            if ((long?)want[k] != old) bad.Add($"archive {k}");
            want[k] = @new;
        }
        foreach (string k in want.Select(f => f.Key).Union(got.Select(f => f.Key)))
            if (!JsonNode.DeepEquals(want[k], got[k])) bad.Add(k);
        return [.. bad];
    }

    /// <summary>core-l0 owner ruling (4), superseded for three fields by fndsa-precompile FP-4 (§0 item 5):
    /// <c>chain/engine-pqz.json</c> is the reset-5 schedule 0 (<c>runs/2026-11-16-testnet-reset5-engine-pqz.json</c>,
    /// untouched) with its 14 PQZL rows relabelled to <see cref="PqzSetIds"/>' <c>/v7</c> id, every row the same, and every
    /// other field the same but exactly the four changes of <see cref="GenesisMlDsa"/> (<c>mldsa44Gas</c> 49,000 →
    /// 111,712, <c>mldsa65Gas</c> 68,000 → 151,712, <c>mldsa87Gas</c> absent → 203,712, <c>selftestGas</c> 2,012,000 → 2,232,000):
    /// the no-rise rule leaves the genesis schedule as the only place the calibrated prices can enter. Every row the same but
    /// the 21 of <see cref="RaisedRows"/> (CTR-PQZ-0011 calibration-raise, owner 2026-12-13). "At the same prices" stands for
    /// every other row and field.</summary>
    [Test]
    public void Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices()
    {
        if (Repo.Set != "n2304-kmax4096") Assert.Ignore("engine-pqz.json is the default set's");
        JsonObject now = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", "engine-pqz.json")))!["schedules"]![0]!.AsObject();
        JsonObject old = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "runs", "2026-11-16-testnet-reset5-engine-pqz.json")))!["schedules"]![0]!.AsObject();
        JsonArray rn = now["pqz"]!.AsArray(), ro = old["pqz"]!.AsArray();
        string pqzl = "0x" + PqzSetIds.PqzlId, pqzh = "0x" + PqzSetIds.PqzhId;
        string retired = ro.Select(r => (string)r!["id"]!).Distinct().Single(i => i != pqzh);
        Assert.That(retired, Is.Not.EqualTo(pqzl));
        Assert.That(rn.Count(r => (string)r!["id"]! == pqzl), Is.EqualTo(14));
        Assert.That(rn.Select(r => (string)r!["id"]!).Distinct(), Is.EquivalentTo(new[] { pqzl, pqzh }));
        Assert.That(ro.Count, Is.EqualTo(rn.Count));
        int raised = 0;
        for (int i = 0; i < ro.Count; i++)
        {
            JsonObject want = ro[i]!.DeepClone().AsObject();
            if ((string)want["id"]! == retired) want["id"] = pqzl;
            var up = RaisedRows.Where(x => x.Op == (int)want["op"]! && ((string)want["id"]!)[2..10] == x.Id && x.StmtLen == (int)want["stmtLen"]!
                && x.Legs == (int?)want["legs"] && x.AuditorOn == (int?)want["auditorOn"]).ToArray();
            if (up.Length == 1)
            {
                Assert.That((long)want["gas"]!, Is.EqualTo(up[0].Old), $"row {i}: the archive's price before the raise");
                want["gas"] = up[0].New;
                raised++;
            }
            Assert.That(JsonNode.DeepEquals(rn[i], want), $"row {i}: {rn[i]!.ToJsonString()} != {want.ToJsonString()}");
        }
        Assert.That(raised, Is.EqualTo(RaisedRows.Length), "every raised row is a row of the archive");
        Assert.That(FirstScheduleMismatches(now, old), Is.Empty, "the schedule's other fields: the archive with the four changes");
        // controls: the archive against itself differs in exactly the four fields; one other field changed is named
        Assert.That(FirstScheduleMismatches(old, old), Is.EquivalentTo(new[] { "mldsa44Gas", "mldsa65Gas", "mldsa87Gas", "selftestGas" }), "the archive itself");
        JsonObject other = now.DeepClone().AsObject();
        other["timestamp"] = "0x1";
        Assert.That(FirstScheduleMismatches(other, old), Is.EqualTo(new[] { "timestamp" }), "a fifth field changed");
    }

    /// <summary>The Merkle hash plan's Task 13 (PQP-0051, PQP-0053, PQP-0054; fndsa-precompile FP-4): the schedule
    /// <c>add-schedule.py</c> appended to the design set's <c>chain/engine-pqz.json</c> after the owner's run of 2026-12-13.
    /// At its activation it passes the two production checks with <see cref="PqzStartupCheck"/>'s arguments (<c>CheckIds</c>
    /// with the PQZL, PQZH and both pool ids, <c>CheckPool</c> with the library's rows and the two pool ids), holds the
    /// complete pool set and op 15 answers the pinned digest. Every price is a saved run's or the preceding schedule's:
    /// the rows of ops 16 and 17 as a map equal to <c>runs/2026-12-26-tax-n2304-kmax4096-prices.json</c>'s (the taxed
    /// payments' calibration), the second auditor's to <c>runs/2026-12-31-aud2-n2304-kmax4096-prices-held.json</c>'s (theirs,
    /// SAU-0025; held for two controls alone, CTR-PQZ-0011 aud2-calibration), the other pool proof rows to
    /// <c>runs/2026-12-13-t13-pool-n2304-kmax4096-engine-pqz.json</c>'s (op 11 over the passes of 2026-12-26 too),
    /// <c>poolSelftestGas</c> the smallest of them and the four op 13 fields that file's; the ordinary rows (op 7's
    /// <c>legs</c> and <c>auditorOn</c> included) and the raw JSON of <c>selftestGas</c> and the three ML-DSA keys the
    /// preceding schedule's; each Falcon key of a kind the price table (<c>runs/2026-12-13-t30-pq-prices.json</c>) holds
    /// present at the table's figure, absent before, its address a precompile from the activation on and not before; a kind
    /// the table lacks absent, its address outside the set. No other key.</summary>
    [Test]
    public void Installed_schedule_starts_with_pool()
    {
        if (Repo.Set != "n2304-kmax4096") Assert.Ignore("engine-pqz.json is the default set's");
        JsonObject file = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", "engine-pqz.json")))!.AsObject();
        JsonObject run = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "runs", "2026-12-13-t13-pool-n2304-kmax4096-engine-pqz.json")))!["schedules"]![0]!.AsObject();
        JsonObject table = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "runs", "2026-12-13-t30-pq-prices.json")))!.AsObject();
        JsonObject taxRun = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "runs", "2026-12-26-tax-n2304-kmax4096-prices.json")))!["schedules"]![0]!.AsObject();
        JsonObject aud2Run = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "runs", "2026-12-31-aud2-n2304-kmax4096-prices-held.json")))!["schedules"]![0]!.AsObject();
        JsonArray sch = file["schedules"]!.AsArray();
        // the fndsa-multi plan's schedule 2 follows (Installed_schedule_activates_fndsa_multi); this test reads schedule 1
        Assert.That(sch.Count, Is.GreaterThanOrEqualTo(2), "the genesis schedule and the one installed after it");
        JsonObject prev = sch[0]!.AsObject(), now = sch[1]!.AsObject();
        ChainSpec cs = Load(g => g["engine"]!["Pqz"] = file.DeepClone());
        PqzChainSpecEngineParameters p = cs.EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();
        ulong t = p.Schedules[1].Timestamp;
        Assert.That(t, Is.GreaterThan(p.Schedules[0].Timestamp));
        // the production checks, PqzStartupCheck's arguments, at the activation
        Assert.DoesNotThrow(() => p.CheckKeys(), "keep, no rise");
        Assert.DoesNotThrow(() => p.CheckIds(t, [.. LibraryIds, .. PoolIdGroups.SelectMany(g => g)]));
        Assert.DoesNotThrow(() => p.CheckPool(t, PqzNative.PoolRows(), PoolIdGroups));
        PqzSchedule s = p.Schedules[1];
        Assert.That(s.PoolComplete, Is.True, "the complete pool set");
        Assert.That(p.Schedules[0].PoolComplete, Is.False);
        Result<byte[]> op15 = PqzPrecompile.Run([PqzSchedule.OpPoolSelftest, 0, 0, 0, 0], s);
        Assert.That(op15.IsSuccess && Convert.ToHexStringLower(op15.Data!) == PqzSetIds.PoolSelftest, "op 15's pinned answer");
        // the pool proof rows: the saved run's map, same keys and values; poolSelftestGas the smallest
        static string Key(JsonNode r) => $"{(int)r["op"]!}/{((string)r["id"]!).ToLowerInvariant()}/{(int)r["stmtLen"]!}/{(int?)r["legs"]}/{(int?)r["auditorOn"]}";
        static System.Collections.Generic.Dictionary<string, string> Rows(JsonObject x, bool pool) =>
            x["pqz"]!.AsArray().Where(r => PqzSchedule.IsPoolOp((int)r!["op"]!) == pool).ToDictionary(r => Key(r!), r => r!.ToJsonString());
        System.Collections.Generic.Dictionary<string, string> got = Rows(now, true), want = Rows(run, true);
        Assert.That(got.Count, Is.EqualTo(PqzNative.PoolRows().Length));
        // the second auditor's rows (SAU-0025), as their calibration of 2026-12-31 gives them: one per library row of ops 20 to 22,
        // and among the ordinary ones ops 18, 19 and C's op 5 under PQZL_AUD2_ID
        static int Op(string key) => int.Parse(key.Split('/')[0]);
        System.Collections.Generic.Dictionary<string, string> ordinary = Rows(now, false), aud2 = Rows(aud2Run, true), aud2Ordinary = Rows(aud2Run, false);
        Assert.That(aud2, Has.Count.EqualTo(PqzNative.PoolRows().Count(r => r.Op >= 20)), "ops 20 to 22: every library row");
        Assert.That(aud2Ordinary.Keys.GroupBy(Op).ToDictionary(g => g.Key, g => g.Count()),
            Is.EquivalentTo(new System.Collections.Generic.Dictionary<int, int> { [5] = 1, [18] = 8, [19] = 4 }), "one per form of PQZL_AUD2_ID");
        // op 17's rows are the taxed payments' calibration's, one per library row; every other pool row is the pool run's
        var tax = Rows(taxRun, true);
        Assert.That(tax, Has.Count.EqualTo(PqzNative.PoolRows().Count(r => r.Op == PqzSchedule.OpPoolNoteOutTax)), "op 17: every library row");
        Assert.That(got, Is.EquivalentTo(want.Concat(tax).Concat(aud2)), "the pool proof rows: the three saved runs'");
        Assert.That((long)now["poolSelftestGas"]!, Is.EqualTo(s.Pqz.Where(r => PqzSchedule.IsPoolOp(r.Op)).Min(r => r.Gas)), "poolSelftestGas: the smallest pool row");
        Assert.That((long)now["poolSelftestGas"]!, Is.EqualTo((long)run["poolSelftestGas"]!));
        foreach (string f in MerkleFields)
            Assert.That(JsonNode.DeepEquals(now[f], run[f]) && run[f] is not null, $"{f}: {now[f]?.ToJsonString()} != the run's {run[f]?.ToJsonString()}");
        // the ordinary rows and the four prices the run does not set: the preceding schedule's, raw JSON, presence included
        // op 16's rows are new here (schedule 0, the reset 5 relabel, keeps its rows): the taxed payments' calibration's, one
        // per S = 0 form; every other ordinary row is the preceding schedule's
        var op16 = Rows(taxRun, false);
        Assert.That(op16.Keys.Count(k => k.StartsWith("16/")), Is.EqualTo(4), "op 16: the four S = 0 forms");
        Assert.That(op16, Has.Count.EqualTo(4), "the calibration: ops 16 and 17 alone");
        Assert.That(ordinary, Is.EquivalentTo(Rows(prev, false).Concat(op16).Concat(aud2Ordinary)), "the ordinary rows: the preceding schedule's, op 16's and the second auditor's");
        foreach (string f in new[] { "selftestGas", "mldsa44Gas", "mldsa65Gas", "mldsa87Gas" })
            Assert.That(JsonNode.DeepEquals(now[f], prev[f]) && now.ContainsKey(f) == prev.ContainsKey(f), $"{f}: {now[f]?.ToJsonString()} != the preceding {prev[f]?.ToJsonString()}");
        // Falcon: exactly the kinds the price table holds, a first activation
        ISpecProvider sp = Provider(cs);
        string[] added = [];
        foreach ((string kind, AddressAsKey a) in new[] { ("fndsa512", (AddressAsKey)PqzAddresses.FnDsa512), ("fndsa1024", (AddressAsKey)PqzAddresses.FnDsa1024) })
        {
            string k = kind + "Gas";
            Assert.That(prev.ContainsKey(k), Is.False, $"{k}: absent before");
            Assert.That(Set(sp, t - 1).Contains(a), Is.False, $"{kind}: no precompile before the activation");
            if (table[kind] is { } fig)
            {
                Assert.That(JsonNode.DeepEquals(now[k], fig), $"{k}: {now[k]?.ToJsonString()} != the table's {fig.ToJsonString()}");
                Assert.That(Set(sp, t).Contains(a), Is.True, $"{kind}: a precompile from the activation");
                added = [.. added, k];
            }
            else
            {
                Assert.That(now.ContainsKey(k), Is.False, $"{k}: withheld, absent");
                Assert.That(Set(sp, t).Contains(a), Is.False, $"{kind}: withheld, no precompile");
            }
        }
        // no other key
        Assert.That(now.Select(x => x.Key), Is.EquivalentTo(prev.Select(x => x.Key).Union(["poolSelftestGas", .. MerkleFields, .. added])), "the keys");
    }

    /// <summary>Task 23's three committed calibration passes (the owner's of 2026-12-16).</summary>
    static readonly string[] FnDsaMultiPasses = [.. Enumerable.Range(1, 3).Select(i => $"2026-12-16-calib-fndsa-multi-23b-pass{i}-fndsa-multi-engine-pqz.json")];

    /// <summary>Spec §9 item 15: per <c>k</c> the highest gas over the passes (each pass file's one schedule).</summary>
    public static System.Collections.Generic.Dictionary<int, long> HighestOfPasses(System.Collections.Generic.IEnumerable<JsonObject> passes) =>
        passes.SelectMany(p => p["fndsaMulti"]!.AsArray()).GroupBy(r => (int)r!["k"]!).ToDictionary(g => g.Key, g => g.Max(r => (long)r!["gas"]!));

    /// <summary>Plan Task 23 Step 3: the selection the test of the installed schedule uses, on made-up passes (the real
    /// three may tie after the rounding to the thousand): <c>row[10]</c> highest in the second pass, the other rows'
    /// highest in the first or the third, so taking the lowest, the first or the last pass shows; three equal figures give
    /// that figure.</summary>
    [Test]
    public void Highest_of_passes_takes_each_rows_highest()
    {
        static JsonObject Pass(params long[] gas) => new()
        {
            ["fndsaMulti"] = new JsonArray([.. gas.Select((g, i) => (JsonNode)new JsonObject { ["k"] = 3 + i, ["gas"] = g })]),
        };
        System.Collections.Generic.Dictionary<int, long> got = HighestOfPasses([Pass(3_100_000, 3_000_000, 6_100_000), Pass(3_000_000, 3_050_000, 6_300_000), Pass(3_050_000, 3_200_000, 6_200_000)]);
        Assert.That(got, Is.EquivalentTo(new System.Collections.Generic.Dictionary<int, long> { [3] = 3_100_000, [4] = 3_200_000, [5] = 6_300_000 }));
        Assert.That(HighestOfPasses([Pass(6_344_000), Pass(6_344_000), Pass(6_344_000)]), Is.EquivalentTo(new System.Collections.Generic.Dictionary<int, long> { [3] = 6_344_000 }), "a tie");
    }

    /// <summary>Plan 2026-12-13-fndsa-multi-l01 Task 23 (CTR-PQZ-0053; spec §9 items 15, 16's Change of 2026-12-16, 21):
    /// <c>chain/engine-pqz.json</c>'s schedule 2 is schedule 1 with exactly <c>fndsaMulti</c> and
    /// <c>fndsaMultiSelftestGas</c> added. Every row <c>k</c> = 3 to 10 is the highest gas of Task 23's three committed
    /// pass files and the self-test price the smallest row (the owner's ruling of 2026-12-16: all eight rows from these
    /// passes); the eight-row file the install read holds the same; <c>row[10]</c> lies in the stops (not below the other
    /// seven rows' smallest, below the placeholder); keep and no rise over the whole list; a first activation:
    /// <c>FNDSA_MULTI</c> a precompile from the activation on and not before; <c>OP_SELFTEST</c>'s price.</summary>
    [Test]
    public void Installed_schedule_activates_fndsa_multi()
    {
        if (Repo.Set != "n2304-kmax4096") Assert.Ignore("engine-pqz.json is the default set's");
        static JsonObject Read(params string[] p) => JsonNode.Parse(File.ReadAllText(Repo.Path_(p)))!.AsObject();
        JsonObject file = Read("pqz-core", "nethermind", "chain", "engine-pqz.json");
        System.Collections.Generic.Dictionary<int, long> want = HighestOfPasses(FnDsaMultiPasses.Select(f =>
        {
            JsonArray one = Read("pqz-core", "nethermind", "runs", f)["schedules"]!.AsArray();
            Assert.That(one.Count, Is.EqualTo(1), f);
            // review CX-7: each pass complete on its own, one row for each k = 3 .. 10 (the grouped maxima hide a missing one)
            Assert.That(one[0]!["fndsaMulti"]!.AsArray().Select(r => (int)r!["k"]!).Order(), Is.EqualTo(Enumerable.Range(FnDsaMultiPrecompile.MinK, FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1)), $"{f}: one row a k");
            return one[0]!.AsObject();
        }));
        Assert.That(want.Keys.Order(), Is.EqualTo(Enumerable.Range(FnDsaMultiPrecompile.MinK, FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1)), "eight rows");
        JsonArray sch = file["schedules"]!.AsArray();
        Assert.That(sch.Count, Is.EqualTo(3), "genesis, the pool schedule and the FNDSA_MULTI schedule");
        JsonObject prev = sch[1]!.AsObject(), now = sch[2]!.AsObject();
        JsonArray rows = now["fndsaMulti"]!.AsArray();
        Assert.That(rows.Select(r => ((int)r!["k"]!, (long)r!["gas"]!)), Is.EqualTo(want.OrderBy(x => x.Key).Select(x => (x.Key, x.Value))), "the rows: the highest of the three passes");
        Assert.That((long)now["fndsaMultiSelftestGas"]!, Is.EqualTo(want.Values.Min()), "the self-test price: the smallest row");
        JsonObject eight = Read("pqz-core", "nethermind", "runs", "2026-12-16-calib-fndsa-multi-23b-max-of-passes-1-3-engine-pqz.json")["schedules"]![0]!.AsObject();
        Assert.That(JsonNode.DeepEquals(eight["fndsaMulti"], rows) && JsonNode.DeepEquals(eight["fndsaMultiSelftestGas"], now["fndsaMultiSelftestGas"]), "the eight-row file: the installed rows");
        Assert.That(want[10], Is.GreaterThanOrEqualTo(want.Where(x => x.Key < 10).Min(x => x.Value)).And.LessThan(PqzChainSpecEngineParameters.PlaceholderRow), "row[10] within the stops");
        Assert.That(prev.ContainsKey("fndsaMulti") || prev.ContainsKey("fndsaMultiSelftestGas"), Is.False, "a first activation");
        JsonObject rest = now.DeepClone().AsObject();
        rest.Remove("fndsaMulti");
        rest.Remove("fndsaMultiSelftestGas");
        rest["timestamp"] = prev["timestamp"]!.DeepClone();
        Assert.That(JsonNode.DeepEquals(rest, prev), "every other key: the preceding schedule's");
        ChainSpec cs = Load(g => g["engine"]!["Pqz"] = file.DeepClone());
        PqzChainSpecEngineParameters p = cs.EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();
        ulong t = p.Schedules[2].Timestamp;
        Assert.That(t, Is.EqualTo(0x6b2221d8UL), "the activation of schedule 2 (Task 23, review CX-7)");
        Assert.That(t, Is.GreaterThan(p.Schedules[1].Timestamp));
        Assert.DoesNotThrow(() => p.CheckKeys(), "keep, no rise");
        Assert.That(p.Schedules[2].FnDsaMultiGas(10), Is.EqualTo(want[10]), "row[10]"); // read after CheckKeys (Validate fills the rows)
        ISpecProvider sp = Provider(cs);
        Assert.That(Set(sp, t - 1).Contains(PqzAddresses.FnDsaMulti), Is.False, "no precompile before the activation");
        Assert.That(Set(sp, t).Contains(PqzAddresses.FnDsaMulti), Is.True, "a precompile from the activation");
        Assert.That(FnDsaMultiPrecompile.Gas([2], p.Schedules[2]), Is.EqualTo((ulong)want.Values.Min()), "OP_SELFTEST's price");
    }

    /// <summary>Review B-1 (spec §9 item 21): <c>fndsaMulti[k=10]</c>'s gas written as a string, <c>"0x7a1200"</c> or
    /// <c>"8000000"</c>, is read as 8,000,000 and refused by name at start-up (<see cref="PqzChainSpecEngineParameters.CheckKeys"/>);
    /// the chainspec writers refuse a string row before (<c>chain/patch-chainspec.py</c>'s <c>placeholder()</c>). Control:
    /// <c>"0x7a11ff"</c> (7,999,999) is read and passes.</summary>
    [Test]
    public void FnDsaMulti_placeholder_written_as_a_string_refused()
    {
        static PqzChainSpecEngineParameters With(string gas10)
        {
            JsonObject s = Schedule(T1);
            s["fndsaMulti"] = new JsonArray([.. Enumerable.Range(3, 7).Select(k => (JsonNode)new JsonObject { ["k"] = k, ["gas"] = 3_000_000 + k }),
                new JsonObject { ["k"] = 10, ["gas"] = gas10 }]);
            s["fndsaMultiSelftestGas"] = 3_000_003;
            return WithPqz(s).EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();
        }
        foreach (string gas10 in new[] { "0x7a1200", "8000000" })
        {
            PqzChainSpecEngineParameters p = With(gas10);
            ArgumentException? e = Assert.Throws<ArgumentException>(() => p.CheckKeys(), gas10);
            Assert.That(e!.Message, Does.StartWith($"PQ_PLACEHOLDER_ROW fndsaMulti[k=10] 0x{T1:x}:"), gas10);
        }
        PqzChainSpecEngineParameters c = With("0x7a11ff");
        Assert.DoesNotThrow(() => c.CheckKeys(), "7,999,999 as a string (control)");
        Assert.That(c.Schedules[0].FnDsaMultiGas(10), Is.EqualTo(7_999_999));
    }

    /// <summary>Plan 5h Task 8d part 2b: the head timestamp the id check reads (and <c>PQZ-START</c> logs) is the block
    /// tree head's when there is one, else the genesis timestamp (empty database), else 0.</summary>
    [Test]
    public void Id_check_head_is_the_block_tree_head_else_the_genesis()
    {
        Assert.That(PqzStartupCheck.IdCheckHead(T2, 7, T1), Is.EqualTo((T2, "block 7")));
        Assert.That(PqzStartupCheck.IdCheckHead(null, null, T1), Is.EqualTo((T1, "genesis, empty database")));
        Assert.That(PqzStartupCheck.IdCheckHead(null, null, null), Is.EqualTo((0UL, "genesis, empty database")));
    }

    [Test]
    public void Stock_provider_with_the_section_fails_closed()
    {
        ChainSpec cs = WithPqz(Schedule(T1));
        Exception? e = Assert.Catch<Exception>(() => new ChainSpecBasedSpecProvider(cs, LimboLogs.Instance));
        Assert.That(e!.ToString(), Does.Contain("not PqzReleaseSpec"));
    }

    [Test]
    public void Plugin_enabled_iff_the_section_is_present()
    {
        Assert.That(new PqzPlugin(Load()).Enabled, Is.False);
        Assert.That(new PqzPlugin(WithPqz(Schedule(T1))).Enabled, Is.True);
        Assert.DoesNotThrow(() => new ChainSpecBasedSpecProvider(Load(), LimboLogs.Instance), "without engine.Pqz the stock provider is untouched");
    }

    /// <summary>Nethermind 2.x calls no plugin <c>Init</c>: the start-up checks (R3) must be a registered step that
    /// runs before the genesis block (on 2.2.0 an <c>Init</c> method compiled and was silently never called).</summary>
    [Test]
    public void Startup_checks_are_a_step_before_genesis()
    {
        Autofac.ContainerBuilder b = new();
        Autofac.ModuleRegistrationExtensions.RegisterModule(b, new PqzModule());
        using Autofac.IContainer c = b.Build();
        Assert.That(Autofac.ResolutionExtensions.Resolve<System.Collections.Generic.IEnumerable<Nethermind.Api.Steps.StepInfo>>(c)
            .Select(i => i.StepType), Does.Contain(typeof(PqzStartupCheck)));
        Nethermind.Api.Steps.RunnerStepDependenciesAttribute a = typeof(PqzStartupCheck)
            .GetCustomAttributes(typeof(Nethermind.Api.Steps.RunnerStepDependenciesAttribute), false)
            .Cast<Nethermind.Api.Steps.RunnerStepDependenciesAttribute>().Single();
        Assert.That(a.Dependents, Does.Contain(typeof(Nethermind.Init.Steps.LoadGenesisBlock)));
        Assert.That(typeof(PqzPlugin).GetMethod("Init"), Is.Null, "no dead Init hook");
    }

    // ---- PQP-0051 (pqz-pool L1 Task 27): the pool rows of the schedules, start-up checks ----

    /// <summary>The set's pool ids (empty at a set without a pool).</summary>
    public static string[] PoolIds => PqzSetIds.PoolIdMds == "" ? [] : [PqzSetIds.PoolIdMds, PqzSetIds.PoolIdP2];

    /// <summary>The library's own proof system ids, as the plugin's start-up check takes them: PQZL, PQZH where the set has
    /// it, the taxed payment's PQZL_TAX_ID (op 16; plan 2026-12-22-pqz-taxed-payment B1) and the second auditor's
    /// PQZL_AUD2_ID (ops 18, 19 and C's op 5; SAU-0025). Never a split id.</summary>
    public static string[] LibraryIds => [.. PqzSetIds.PqzhId == "" ? [PqzSetIds.PqzlId] : new[] { PqzSetIds.PqzlId, PqzSetIds.PqzhId }, PqzSetIds.PqzlTaxId, PqzSetIds.PqzlAud2Id];

    /// <summary>The set's tax pool ids, op 17's (empty at a set without a pool).</summary>
    public static string[] TaxPoolIds => PqzSetIds.PoolTaxIdMds == "" ? [] : [PqzSetIds.PoolTaxIdMds, PqzSetIds.PoolTaxIdP2];

    /// <summary>The set's pool ids as the start-up check takes them: the pool's, op 17's, ops 20 and 21's, op 22's.</summary>
    public static string[][] PoolIdGroups => PqzSetIds.PoolIdMds == "" ? [[], [], [], []] :
        [PoolIds, TaxPoolIds, [PqzSetIds.PoolAud2IdMds, PqzSetIds.PoolAud2IdP2], [PqzSetIds.PoolTaxAud2IdMds, PqzSetIds.PoolTaxAud2IdP2]];

    /// <summary>The pool ops of each of <see cref="PoolIdGroups"/>.</summary>
    public static readonly int[][] PoolOpGroups = [[8, 9, 10, 11, 12, 14], [17], [20, 21], [22]];

    /// <summary>Op 13's four price fields (PQP-0051 with PQP-0054) in their order: (mode, hashMatrix) = (APPEND, MDS),
    /// (APPEND, Poseidon2), (PATH, MDS), (PATH, Poseidon2).</summary>
    public static readonly string[] MerkleFields = ["poolAppendMdsGas", "poolAppendP2Gas", "poolPathMdsGas", "poolPathP2Gas"];

    /// <summary><see cref="WithPool"/>'s op 13 prices, pairwise distinct fixture values (not prices), so a selector that
    /// takes another field's price shows; below every proof row.</summary>
    public static readonly long[] MerklePrices = [101, 103, 107, 109];

    /// <summary><paramref name="s"/> with the library's pool rows (every row but index <paramref name="skip"/>),
    /// <c>poolSelftestGas</c> (none when null) and op 13's four prices (<see cref="MerklePrices"/>).</summary>
    public static JsonObject WithPool(JsonObject s, int skip = -1, long? poolSelftestGas = 120_000)
    {
        JsonArray rows = s["pqz"]!.AsArray();
        PoolRow[] lib = PqzNative.PoolRows();
        for (int i = 0; i < lib.Length; i++)
            if (i != skip)
                rows.Add(new JsonObject { ["op"] = lib[i].Op, ["id"] = "0x" + Convert.ToHexStringLower(lib[i].Id), ["stmtLen"] = lib[i].StmtLen, ["gas"] = 2_000_000 });
        if (poolSelftestGas is { } g) s["poolSelftestGas"] = g;
        for (int i = 0; i < MerkleFields.Length; i++) s[MerkleFields[i]] = MerklePrices[i];
        return s;
    }

    public static PqzChainSpecEngineParameters Params(params JsonObject[] s) =>
        WithPqz(s).EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();

    private static void NeedPool()
    {
        if (PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
    }

    [Test]
    public void Complete_pool_schedule_starts()
    {
        NeedPool();
        Assert.That(PqzNative.PoolRows(), Is.Not.Empty, "the library's pool table");
        PqzChainSpecEngineParameters p = Params(Schedule(T1), WithPool(Schedule(T2)));
        Assert.DoesNotThrow(() => p.CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups), "a later schedule adds the pool");
        Assert.That(p.Schedules.Select(x => x.PoolComplete), Is.EqualTo(new[] { false, true }));
        string[] ids = [.. LibraryIds, .. PoolIdGroups.SelectMany(g => g)];
        Assert.DoesNotThrow(() => p.CheckIds(T1, ids), "the pool ids are library ids");
    }

    /// <summary>The taxed payout (plan 2026-12-22-pqz-taxed-payment B1, PPX-0011): op 17's rows are in the library's pool
    /// table under the two tax pool ids only, and belong to the one complete pool row set.</summary>
    [Test]
    public void Pool_schedule_complete_with_op17_starts()
    {
        NeedPool();
        PoolRow[] lib = PqzNative.PoolRows();
        for (int g = 0; g < PoolOpGroups.Length; g++)
            foreach (int op in PoolOpGroups[g])
            {
                string[] ids = lib.Where(r => r.Op == op).Select(r => Convert.ToHexStringLower(r.Id)).Distinct().Order().ToArray();
                Assert.That(ids, Is.EqualTo(PoolIdGroups[g].Order().ToArray()), $"op {op} under its own group's two ids");
            }
        Assert.That(lib.All(r => PoolOpGroups.Any(g => g.Contains(r.Op))), "no other op");
        Assert.DoesNotThrow(() => CheckPool([WithPool(Schedule(T1))]), "the complete set, op 17 included");
    }

    [Test]
    public void Pool_schedule_missing_an_op17_row_refused()
    {
        NeedPool();
        PoolRow[] lib = PqzNative.PoolRows();
        int at = Array.FindIndex(lib, r => r.Op == PqzSchedule.OpPoolNoteOutTax);
        Assert.That(at, Is.GreaterThanOrEqualTo(0));
        Exception? e = Assert.Throws<ArgumentException>(() => CheckPool([WithPool(Schedule(T1), skip: at)]));
        Assert.That(e!.Message, Does.Contain("without the complete row set"));
        // an op 17 row under a pool id, and another pool op's row under a tax pool id: refused by the id rule
        foreach ((int op, string id) in new[] { (PqzSchedule.OpPoolNoteOutTax, PoolIds[0]), (11, TaxPoolIds[0]) })
        {
            JsonObject s = WithPool(Schedule(T1));
            s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = op, ["id"] = "0x" + id, ["stmtLen"] = 999_999, ["gas"] = 2_000_000 });
            e = Assert.Throws<ArgumentException>(() => CheckPool([s]), $"op {op} under {id[..8]}");
            Assert.That(e!.Message, Does.Contain("op 17 exactly the tax pool ids"));
        }
    }

    /// <summary>The payouts with the second auditor (SAU-0025, SAU-0028): a schedule without one row of op 20, 21 or 22 is
    /// incomplete, and a row of each group takes no other group's id.</summary>
    [Test]
    public void Pool_schedule_missing_an_aud2_row_or_under_another_group_refused()
    {
        NeedPool();
        PoolRow[] lib = PqzNative.PoolRows();
        foreach (int op in new[] { 20, 21, 22 })
        {
            int at = Array.FindIndex(lib, r => r.Op == op);
            Assert.That(at, Is.GreaterThanOrEqualTo(0), $"op {op}");
            Exception? e = Assert.Throws<ArgumentException>(() => CheckPool([WithPool(Schedule(T1), skip: at)]), $"without an op {op} row");
            Assert.That(e!.Message, Does.Contain("without the complete row set"));
        }
        for (int g = 0; g < PoolOpGroups.Length; g++)
            for (int other = 0; other < PoolIdGroups.Length; other++)
            {
                JsonObject s = WithPool(Schedule(T1));
                s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = PoolOpGroups[g][^1], ["id"] = "0x" + PoolIdGroups[other][0], ["stmtLen"] = 999_999, ["gas"] = 2_000_000 });
                if (other == g) Assert.DoesNotThrow(() => CheckPool([s]), "control: its own group's id");
                else
                    Assert.That(Assert.Throws<ArgumentException>(() => CheckPool([s]), $"op {PoolOpGroups[g][^1]} under group {other}")!.Message,
                        Does.Contain("ops 20 and 21 exactly the second auditor's pool ids"));
            }
        Assert.Throws<ArgumentException>(() => Params(WithPool(Schedule(T1))).CheckPool(T1, lib, PoolIds, TaxPoolIds), "a missing group");
    }

    [Test]
    public void Partial_pool_rows_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => Params(WithPool(Schedule(T1))).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups), "control: every row");
        Exception? e = Assert.Throws<ArgumentException>(() => Params(WithPool(Schedule(T1), skip: 0)).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("without the complete row set"));
    }

    [Test]
    public void PoolSelftestGas_without_rows_refused()
    {
        NeedPool();
        JsonObject s = Schedule(T1);
        s["poolSelftestGas"] = 120_000;
        Exception? e = Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("without the complete row set"));
        e = Assert.Throws<ArgumentException>(() => Params(WithPool(Schedule(T1), poolSelftestGas: null)).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("without the complete row set"), "every row, no poolSelftestGas");
    }

    [Test]
    public void Later_schedule_dropping_pool_rows_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => Params(WithPool(Schedule(T1)), WithPool(Schedule(T2))).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups), "control");
        Exception? e = Assert.Throws<ArgumentException>(() => Params(WithPool(Schedule(T1)), Schedule(T2)).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("drops the pool rows"));
        e = Assert.Throws<ArgumentException>(() => Params(WithPool(Schedule(T1)), Schedule(T2)).CheckPool(T2 + 5, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("drops the pool rows"), "the dropping schedule in force, the earlier one past");
    }

    [Test]
    public void Pool_row_with_pqzh_id_refused()
    {
        NeedPool();
        string other = PqzSetIds.PqzhId == "" ? PqzSetIds.PqzlId : PqzSetIds.PqzhId;
        JsonObject s = WithPool(Schedule(T1));
        JsonArray rows = s["pqz"]!.AsArray();
        rows.First(r => PqzSchedule.IsPoolOp((int)r!["op"]!))!["id"] = "0x" + other;
        Exception? e = Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("a pool op (8 .. 12, 14) takes exactly the pool ids"));
        // review X-16: the other direction, an op 1 .. 7 row with a pool id
        s = WithPool(Schedule(T1));
        s["pqz"]!.AsArray().First(r => !PqzSchedule.IsPoolOp((int)r!["op"]!))!["id"] = "0x" + PqzSetIds.PoolIdMds;
        e = Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("a pool op (8 .. 12, 14) takes exactly the pool ids"));
    }

    /// <summary>At a set without a pool (n2816-kmax65536; here simulated at every set with no pool ids and no table): a
    /// schedule holding <c>poolSelftestGas</c> or a pool row is refused.</summary>
    [Test]
    public void No_pool_set_refuses_pool_rows()
    {
        string[][] none = [[], [], [], []];
        PoolRow[] noRows = [];
        Assert.DoesNotThrow(() => Params(Schedule(T1)).CheckPool(T1, noRows, none), "control: no pool rows");
        JsonObject s = Schedule(T1);
        s["poolSelftestGas"] = 120_000;
        Exception? e = Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, noRows, none));
        Assert.That(e!.Message, Does.Contain("at a set without a pool"));
        s = Schedule(T1);
        s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = 8, ["id"] = "0x" + PqzSetIds.PqzlId, ["stmtLen"] = 1000, ["gas"] = 1_000_000 });
        Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, noRows, none), "a pool row");
        if (PoolIds.Length == 0)
        {
            Assert.That(PqzNative.PoolRows(), Is.Empty, "no pool table at " + SelfTest.Set);
            Assert.That(PqzSetIds.PoolSelftest, Is.Empty);
        }
    }

    // ---- PQP-0051 with PQP-0054 (the Merkle hash plan's Task 9): op 13's four prices in the schedule check ----

    private static void CheckPool(JsonObject[] s, ulong head = T1) => Params(s).CheckPool(head, PqzNative.PoolRows(), PoolIdGroups);

    [Test]
    public void Complete_pool_schedule_with_merkle_hash_prices_starts()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([Schedule(T1)]), "control: a pool-free schedule");
        PqzChainSpecEngineParameters p = Params(Schedule(T1), WithPool(Schedule(T2)));
        Assert.DoesNotThrow(() => p.CheckPool(T1, PqzNative.PoolRows(), PoolIdGroups));
        Assert.That(p.Schedules.Select(x => x.PoolComplete), Is.EqualTo(new[] { false, true }));
        PqzSchedule s = p.Schedules[1];
        Assert.That(new[] { s.PoolAppendMdsGas, s.PoolAppendP2Gas, s.PoolPathMdsGas, s.PoolPathP2Gas }, Is.EqualTo(MerklePrices.Select(x => (long?)x)), "the four fields in order");
    }

    /// <summary>Any one of the four prices mentions the pool: alone (no pool proof row, no <c>poolSelftestGas</c>, no
    /// earlier complete schedule) it is refused by the incomplete-pool diagnostic.</summary>
    [Test]
    public void One_merkle_hash_price_alone_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([Schedule(T1)]), "control: the ordinary rows alone");
        foreach (string f in MerkleFields)
        {
            JsonObject s = Schedule(T1);
            s[f] = 101;
            Exception? e = Assert.Throws<ArgumentException>(() => CheckPool([s]), f);
            Assert.That(e!.Message, Does.Contain("without the complete row set"), f);
        }
    }

    [Test]
    public void Each_merkle_hash_price_missing_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([WithPool(Schedule(T1))]), "control: complete");
        foreach (string f in MerkleFields)
        {
            JsonObject s = WithPool(Schedule(T1));
            s.Remove(f);
            Exception? e = Assert.Throws<ArgumentException>(() => CheckPool([s]), f);
            Assert.That(e!.Message, Does.Contain("without the complete row set"), f);
            Assert.That(e.Message, Does.Contain(f + " absent"), f);
        }
    }

    [Test]
    public void MerkleHash_price_not_positive_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([WithPool(Schedule(T1))]), "control: complete");
        foreach (string f in MerkleFields)
            foreach (long v in new long[] { 0, -1 })
            {
                JsonObject s = WithPool(Schedule(T1));
                s[f] = v;
                Exception? e = Assert.Catch<Exception>(() => CheckPool([s]), $"{f} {v}");
                Assert.That(e!.ToString(), Does.Contain(f), $"{f} {v}: the field named");
                Assert.That(e.ToString(), Does.Not.Contain("without the complete row set"), $"{f} {v}: refused by its value");
            }
    }

    /// <summary>At a set without a pool (simulated at every set: no pool ids, no table): the ordinary-only schedule is
    /// accepted, and one op 13 price refused with the no-pool diagnostic.</summary>
    [Test]
    public void MerkleHash_price_at_no_pool_set_refused()
    {
        string[][] none = [[], [], [], []];
        PoolRow[] noRows = [];
        Assert.DoesNotThrow(() => Params(Schedule(T1)).CheckPool(T1, noRows, none), "control: no pool");
        foreach (string f in MerkleFields)
        {
            JsonObject s = Schedule(T1);
            s[f] = 101;
            Exception? e = Assert.Throws<ArgumentException>(() => Params(s).CheckPool(T1, noRows, none), f);
            Assert.That(e!.Message, Does.Contain("at a set without a pool"), f);
        }
    }

    [Test]
    public void Later_schedule_dropping_a_merkle_hash_price_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([WithPool(Schedule(T1)), WithPool(Schedule(T2))]), "control");
        foreach (string f in MerkleFields)
            foreach (ulong head in new[] { T1, T2 + 5 })
            {
                JsonObject later = WithPool(Schedule(T2));
                later.Remove(f);
                Assert.Throws<ArgumentException>(() => CheckPool([WithPool(Schedule(T1)), later], head), $"{f} dropped, head {head}");
            }
    }

    /// <summary>Op 13 is reserved: an ordinary <c>(op, id, stmtLen)</c> row naming it is refused, even in an otherwise
    /// complete schedule.</summary>
    [Test]
    public void Ordinary_row_naming_merkle_hash_refused()
    {
        NeedPool();
        Assert.DoesNotThrow(() => CheckPool([WithPool(Schedule(T1))]), "control: complete");
        JsonObject s = WithPool(Schedule(T1));
        s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = 13, ["id"] = "0x" + PqzSetIds.PqzlId, ["stmtLen"] = 1000, ["gas"] = 1_000_000 });
        Exception? e = Assert.Catch<Exception>(() => CheckPool([s]));
        Assert.That(e!.ToString(), Does.Contain("op 13 (1..255, not 6, 13 or 15)"));
    }
}

public class AssemblyTests
{
    [Test]
    public void Plugin_references_only_base_image_assemblies_and_the_framework()
    {
        string refDir = Repo.Path_("pqz-core", "nethermind", "ref");
        string fw = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
        var refs = typeof(PqzPlugin).Assembly.GetReferencedAssemblies().Select(a => a.Name!).OrderBy(n => n).ToList();
        TestContext.Progress.WriteLine("Nethermind.Pqz.dll references: " + string.Join(", ", refs));
        foreach (string n in refs)
            Assert.That(File.Exists(Path.Combine(refDir, n + ".dll")) || File.Exists(Path.Combine(fw, n + ".dll")), n);
        string outDir = Path.GetDirectoryName(typeof(PqzPlugin).Assembly.Location)!;
        Assert.That(File.Exists(Path.Combine(Repo.Path_("pqz-core", "nethermind", "Nethermind.Pqz", "bin", "Release", "net10.0"), "Nethermind.Core.dll")), Is.False, "nothing of Nethermind in the plugin's own output");
    }
}
