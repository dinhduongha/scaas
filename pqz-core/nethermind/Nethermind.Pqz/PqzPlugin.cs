using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autofac;
using Autofac.Core;
using Nethermind.Api.Extensions;
using Nethermind.Api.Steps;
using Nethermind.Blockchain;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm;
using Nethermind.Init.Steps;
using Nethermind.Logging;
using Nethermind.Specs.ChainSpecStyle;

namespace Nethermind.Pqz;

/// <summary>
/// P6f D1: <c>Nethermind.Pqz</c> — enabled iff the chainspec has <c>engine.Pqz</c>; registers the PQZ spec and
/// precompile providers; at start-up (R3) checks that both registrations won, that .NET's ML-DSA is supported and
/// gives the compiled-in known answers (review R4-C4, <see cref="MlDsaKat"/>), that the library's SHA-256 equals the
/// reviewed one (review W-G), then (only then) that the library's Falcon export gives its compiled-in known answers
/// (fndsa-precompile FP-5, <see cref="FnDsaKat"/>), that <c>FNDSA_MULTI</c>'s <c>OP_SELFTEST</c> gives its compiled-in word
/// (CTR-PQZ-0052, <see cref="FnDsaMultiPrecompile.CheckSelftest"/>), that <c>OP_SELFTEST</c> equals the compiled-in hash, that the library accepts the set's
/// <c>R_REG</c> vector under <see cref="PqzSetIds"/>' ids and refuses it flipped (core-l0 CPZ-1, <see cref="SelfTest.Probe(SelfTest.Precompile)"/>), that op 15 answers
/// <see cref="PqzSetIds.PoolSelftest"/> and that the schedules' pool rows are the library's complete pool table or none
/// (PQP-0051, <see cref="PqzChainSpecEngineParameters.CheckPool"/>), and that the schedule in force and
/// every later one (from the block tree head on) carry only the library's proofSystemIds (review R4-C3, <see cref="PqzSetIds"/>), then logs
/// <c>PQZ-START</c> (library SHA-256, self-test, input limit <c>max_input</c>, the head timestamp the id check read, OpenSSL version, ML-DSA KAT, Falcon KAT, schedules,
/// addresses, and whether the schedule in force at that head carries <c>mldsa87Gas</c>, i.e. whether <c>MLDSA87</c> is
/// active there, and likewise the two Falcon keys). Any failure: <c>PQZ-REFUSE</c> and exit 120. The checks run in <see cref="PqzStartupCheck"/>.
/// </summary>
public class PqzPlugin(ChainSpec chainSpec) : INethermindPlugin
{
    public string Name => "Pqz";
    public string Description => "SCaaS PQZ (PQZL + PQZH), ML-DSA-44 / -65 / -87, Falcon-512 / -1024 and FNDSA_MULTI precompiles (pq-zero-knowledge.md CTR-PQZ-10; MLDSA87 under a schedule with mldsa87Gas, CTR-UA-39; FNDSA512 / FNDSA1024 under fndsa512Gas / fndsa1024Gas, fndsa-precompile FP-4)";
    public string Author => "SCaaS";
    public bool MustInitialize => true;

    public bool Enabled =>
        chainSpec.EngineChainSpecParametersProvider?.AllChainSpecParameters.OfType<PqzChainSpecEngineParameters>().Any() == true;

    public IModule Module => new PqzModule();
}

/// <summary>R3, the start-up checks (Nethermind 2.x retired the plugin <c>Init</c> hook for init steps, #12326): after
/// the block tree, before the genesis block runs any EVM code (the Taiko pattern; block production, sync and RPC
/// execution all come after <see cref="LoadGenesisBlock"/>). Any failure: <c>PQZ-REFUSE</c> and exit 120.</summary>
[RunnerStepDependencies(dependencies: [typeof(InitializeBlockTree)], dependents: [typeof(LoadGenesisBlock)])]
public class PqzStartupCheck(ChainSpec chainSpec, ISpecProvider sp, IPrecompileProvider pp, IBlockTree blockTree, ILogManager logManager) : IStep
{
    /// <summary>The timestamp the id check (R4-C3) reads and where it came from, logged in <c>PQZ-START</c> (plan 5h Task
    /// 8d part 2b): the block tree head's (<c>block n</c>), or the genesis timestamp on an empty database.</summary>
    public static (ulong Timestamp, string From) IdCheckHead(ulong? headTimestamp, ulong? headNumber, ulong? genesisTimestamp) =>
        headTimestamp is { } t ? (t, $"block {headNumber}") : (genesisTimestamp ?? 0, "genesis, empty database");

    /// <summary>The set's pool ids by <see cref="PqzSchedule.PoolIdGroup"/>; every group empty at a set without a pool.</summary>
    public static readonly string[][] PoolIds = PqzSetIds.PoolIdMds == "" ? [[], [], [], []] :
    [
        [PqzSetIds.PoolIdMds, PqzSetIds.PoolIdP2],
        [PqzSetIds.PoolTaxIdMds, PqzSetIds.PoolTaxIdP2],
        [PqzSetIds.PoolAud2IdMds, PqzSetIds.PoolAud2IdP2],
        [PqzSetIds.PoolTaxAud2IdMds, PqzSetIds.PoolTaxAud2IdP2],
    ];

    /// <summary>One <c>PQZ-WARN</c> line naming every row of the schedules still marked <see cref="PqzRow.Provisional"/> (a
    /// price nobody measured), on every chain; null without one.</summary>
    public static string? ProvisionalRows(PqzChainSpecEngineParameters p)
    {
        string[] rows = [.. p.Schedules.SelectMany(s => s.Pqz.Where(r => r.Provisional is not null)
            .Select(r => $"{s.Timestamp}: op {r.Op} id {Convert.ToHexStringLower(r.Id)[..8]} stmtLen {r.StmtLen}{(r.Legs is null ? "" : $" legs {r.Legs} auditorOn {r.AuditorOn}")} gas {r.Gas}"))];
        return rows.Length == 0 ? null : $"PQZ-WARN {rows.Length} rows with a provisional price, not a measured one (schedule: row): {string.Join("; ", rows)}";
    }

    /// <summary>What a node that passed the checks says: <paramref name="start"/>, then <see cref="ProvisionalRows"/>.</summary>
    public static void Report(string start, PqzChainSpecEngineParameters p, ILogger log)
    {
        Console.Error.WriteLine(start);
        if (log.IsInfo) log.Info(start);
        if (ProvisionalRows(p) is not { } warn) return;
        Console.Error.WriteLine(warn);
        if (log.IsWarn) log.Warn(warn);
    }

    /// <summary>The start-up checks in their order; returns the <c>PQZ-START</c> line, any failure throws (the caller's
    /// <c>PQZ-REFUSE</c>). <paramref name="expectedLibrarySha256"/> and <paramref name="fndsa"/> (the Falcon export, the
    /// managed seam) are the tests' seams. fndsa-precompile FP-5: the library's pin (<see cref="SelfTest.CheckLibrary"/>)
    /// first, only then the Falcon export is resolved and called (<see cref="FnDsaKat"/>); the managed ML-DSA known
    /// answers keep their place before them.</summary>
    public static string Check(ChainSpec chainSpec, ISpecProvider sp, IPrecompileProvider pp, ulong? headTimestamp, ulong? headNumber,
        string expectedLibrarySha256 = SelfTest.ExpectedLibrarySha256, FnDsa.StatusFn? fndsa = null, PqzPrecompile.CallFn? multi = null)
    {
        if (sp is not PqzChainSpecBasedSpecProvider) throw new InvalidOperationException($"ISpecProvider is {sp.GetType().FullName}, not PqzChainSpecBasedSpecProvider");
        if (pp is not PqzPrecompileProvider) throw new InvalidOperationException($"IPrecompileProvider is {pp.GetType().FullName}, not PqzPrecompileProvider");
        if (!MLDsa.IsSupported) throw new InvalidOperationException("System.Security.Cryptography.MLDsa is not supported (OpenSSL >= 3.5 needed)");
        string kat = MlDsaKat.Run();
        if (kat != MlDsaKat.ExpectedHash) throw new InvalidOperationException($"ML-DSA known-answer verdicts {kat} != {MlDsaKat.ExpectedHash}");
        PqzChainSpecEngineParameters p = chainSpec.EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>();
        p.ValidateGenesis(chainSpec.Genesis?.Timestamp ?? 0);
        // R4-C3 from the block tree, not the wall clock (owner 2026-10-26, review of fix part b I-1): the head's
        // timestamp; on an empty database (no head yet: this step runs before LoadGenesisBlock) the genesis one
        (ulong head, string headFrom) = IdCheckHead(headTimestamp, headNumber, chainSpec.Genesis?.Timestamp);
        // fndsa-precompile FP-4: the genesis guard, then keep and no rise over the whole schedule list (not from the head)
        foreach (Address a in PqzAddresses.Reserved)
            if (chainSpec.Allocations?.ContainsKey(a) == true) throw new InvalidOperationException($"PQ_ALLOC_RESERVED {a}");
        p.CheckKeys();
        // the pool ids (PQP-0051) join the library's ids where the set has a pool. The taxed payment (plan
        // 2026-12-22-pqz-taxed-payment B1) and the second auditor's (SAU-0025): op 16 under PQZL_TAX_ID, ops 18 and 19 and C's
        // op 5 under PQZL_AUD2_ID; never a split id: it has no row and answers zero as a row absent from the schedule
        p.CheckIds(head, [.. (PqzSetIds.PqzhId == "" ? [PqzSetIds.PqzlId] : new[] { PqzSetIds.PqzlId, PqzSetIds.PqzhId }), PqzSetIds.PqzlTaxId, PqzSetIds.PqzlAud2Id, .. PoolIds.SelectMany(g => g)]);
        // the reviewed library, its OP_SELFTEST, and the R_REG probe under PqzSetIds' ids (core-l0 CPZ-1)
        (string sha, string st) = SelfTest.CheckLibrary(PqzNative.Call, expectedLibrarySha256);
        // fndsa-precompile FP-5: the Falcon export's known answers, after the pin, before the precompile set is built
        string fnKat = FnDsaKat.Run(fndsa ?? PqzNative.FnDsaVerify);
        // CTR-PQZ-0052: FNDSA_MULTI's limit and OP_SELFTEST against the compiled-in word, after the pin
        string multiSt = FnDsaMultiPrecompile.CheckSelftest(multi ?? PqzNative.FnDsaMultiCall);
        // the library's input limit (pqz_max_input) read here, not first on the consensus path: a missing symbol or
        // an overflow is PQZ-REFUSE at start-up (review 8d1 M1)
        int maxInput = PqzNative.MaxInput;
        if (maxInput <= 0) throw new InvalidOperationException($"pqz_max_input() = {maxInput}");
        // PQP-0051: the pool rows of the schedules against the library's pool table (pqz_pool_rows)
        PoolRow[] poolRows = PqzNative.PoolRows();
        p.CheckPool(head, poolRows, PoolIds);
        PqzSchedule? atHead = p.ScheduleAt(head);
        return $"PQZ-START sha256={sha} selftest={st} max_input={maxInput} pool_rows={poolRows.Length} pool_at_head={(atHead?.PoolComplete == true ? "on" : "off")} id_check_head={head} ({headFrom}) openssl={MlDsaKat.OpenSslVersion} mldsa_kat={kat} fndsa_kat={fnKat} fndsa_multi_selftest={multiSt} fndsa_multi_max_input={PqzNative.FnDsaMultiMaxInput} set={SelfTest.Set} addresses=PQZ:{PqzAddresses.Pqz},MLDSA44:{PqzAddresses.MlDsa44},MLDSA65:{PqzAddresses.MlDsa65},MLDSA87:{PqzAddresses.MlDsa87},FNDSA512:{PqzAddresses.FnDsa512},FNDSA1024:{PqzAddresses.FnDsa1024},FNDSA_MULTI:{PqzAddresses.FnDsaMulti} mldsa87_at_head={(atHead?.MlDsa87Gas is { } g87 ? $"on ({g87} gas)" : "off (no mldsa87Gas)")} fndsa_at_head=512:{(atHead?.FnDsa512Gas is { } f9 ? $"on ({f9} gas)" : "off")},1024:{(atHead?.FnDsa1024Gas is { } f10 ? $"on ({f10} gas)" : "off")} fndsa_multi_at_head={(atHead?.FnDsaMulti is not null ? "on" : "off")} schedules=[{string.Join("; ", p.Schedules)}]";
    }

    public Task Execute(CancellationToken cancellationToken)
    {
        ILogger log = logManager.GetClassLogger<PqzPlugin>();
        PqzPrecompile.Log = logManager.GetClassLogger<PqzPrecompile>();
        try
        {
            string msg = Check(chainSpec, sp, pp, blockTree.Head?.Timestamp, blockTree.Head?.Number);
            Report(msg, chainSpec.EngineChainSpecParametersProvider.GetChainSpecParameters<PqzChainSpecEngineParameters>(), log);
        }
        catch (Exception e)
        {
            string msg = $"PQZ-REFUSE {e.GetType().Name}: {e.Message}; exit {PqzPrecompile.ExitCode}";
            Console.Error.WriteLine(msg);
            Console.Error.Flush();
            if (log.IsError) log.Error(msg, e);
            Environment.Exit(PqzPrecompile.ExitCode);
        }
        return Task.CompletedTask;
    }
}

public class PqzModule : Module
{
    protected override void Load(ContainerBuilder builder)
    {
        base.Load(builder);
        builder
            .AddSingleton<ISpecProvider, PqzChainSpecBasedSpecProvider>()
            .AddSingleton<IPrecompileProvider, PqzPrecompileProvider>()
            .AddStep(typeof(PqzStartupCheck));
    }
}
