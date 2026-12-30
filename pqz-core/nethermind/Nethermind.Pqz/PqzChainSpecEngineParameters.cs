using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using Nethermind.Specs;
using Nethermind.Specs.ChainSpecStyle;

namespace Nethermind.Pqz;

/// <summary>
/// The chainspec section <c>engine.Pqz</c> (P6f D2), strict: a missing or unknown key, an empty or unsorted schedule
/// list, a duplicate timestamp or row, or a price below EIP-8355's ⇒ start-up error. Not a seal engine
/// (<see cref="SealEngineType"/> null). Nethermind instantiates this class for any chainspec whose <c>engine</c> has a
/// <c>Pqz</c> key, whichever spec provider wins; <see cref="ApplyToReleaseSpec"/> then fails closed unless the spec is
/// a <see cref="PqzReleaseSpec"/>.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class PqzChainSpecEngineParameters : IChainSpecEngineParameters
{
    public const string Engine = "Pqz";

    [JsonIgnore] public string EngineName => Engine;
    [JsonIgnore] public string? SealEngineType => null;

    public required List<PqzSchedule> Schedules { get; init; }

    private bool _valid;

    /// <summary>Structure checks (no genesis needed); idempotent.</summary>
    public void Validate()
    {
        if (_valid) return;
        if (Schedules is null || Schedules.Count == 0) throw new ArgumentException("engine.Pqz: no schedules");
        for (int i = 0; i < Schedules.Count; i++)
        {
            PqzSchedule s = Schedules[i] ?? throw new ArgumentException($"engine.Pqz: schedule {i} is null");
            if (i > 0 && s.Timestamp <= Schedules[i - 1].Timestamp)
                throw new ArgumentException($"engine.Pqz: schedule timestamps must increase strictly ({Schedules[i - 1].Timestamp} then {s.Timestamp})");
            s.Validate();
        }
        _valid = true;
    }

    /// <summary>The first timestamp is either the genesis timestamp (a new chain: active from block 0, owner
    /// 2026-10-15 for the SCaaS testnet reset) or after it (an upgrade: history before it is unchanged); before genesis
    /// is an error.</summary>
    public void ValidateGenesis(ulong genesisTimestamp)
    {
        Validate();
        if (Schedules[0].Timestamp < genesisTimestamp)
            throw new ArgumentException($"engine.Pqz: first timestamp {Schedules[0].Timestamp} is before genesis ({genesisTimestamp})");
    }

    /// <summary>Review R4-C3: every row of the schedule in force at <paramref name="head"/> + 1 (the earliest timestamp
    /// the next block can have: a child's timestamp is greater than its parent's; <paramref name="head"/> is the block
    /// tree head's timestamp, the genesis timestamp on an empty database) and of every later schedule carries one of
    /// <paramref name="ids"/> (the library's proofSystemIds, lower-case hex), else an exception (the plugin's
    /// PQZ-REFUSE). Earlier schedules are not checked: the node never executes them again (owner 2026-10-26, review of
    /// fix part b I-1).</summary>
    public void CheckIds(ulong head, string[] ids)
    {
        Validate();
        int first = 0;
        for (int i = 0; i < Schedules.Count; i++) if (Schedules[i].Timestamp <= head + 1) first = i;
        for (int i = first; i < Schedules.Count; i++)
            foreach (PqzRow r in Schedules[i].Pqz)
                if (Array.IndexOf(ids, Convert.ToHexStringLower(r.Id)) < 0)
                    throw new ArgumentException($"engine.Pqz schedule {Schedules[i].Timestamp}: row op {r.Op} id {Convert.ToHexStringLower(r.Id)} is not the library's ({string.Join(", ", ids)})");
    }

    /// <summary>PQP-0051 (pqz-pool L1 Task 27; with PQP-0054, the Merkle hash plan's Task 9), the start-up checks of the
    /// pool rows against <paramref name="library"/> (the library's pool length table, <see cref="PqzNative.PoolRows"/>) and
    /// <paramref name="poolIds"/> (the set's pool ids by <see cref="PqzSchedule.PoolIdGroup"/>, lower-case hex; each group empty at a set without a pool), each an exception
    /// (the plugin's PQZ-REFUSE), over the schedule in force at <paramref name="head"/> + 1 and every later one (as
    /// <see cref="CheckIds"/>): a pool-op row (8 .. 12, 14) whose id is not a pool id, or another op's row with a pool id
    /// (review X-16); at a set without a pool, a schedule that mentions the pool (any pool row, <c>poolSelftestGas</c> or
    /// one of op 13's four prices); a schedule that mentions the pool without the complete set (every library row,
    /// <c>poolSelftestGas</c> and the four prices); a schedule later than one holding the complete set that does not hold
    /// it too (R2-X-1). Sets <see cref="PqzSchedule.PoolComplete"/> on every schedule (the gating of ops 13 and 15).
    /// The taxed payout's op 17 (spec 2026-12-22-pqz-pool-taxed-payment PPX-0011) and the payouts with the second auditor,
    /// ops 20 to 22 (spec 2026-12-27-second-auditor SAU-0025), are pool ops whose rows take exactly their own group's two ids;
    /// their rows belong to the one complete row set, so a schedule without them is incomplete.</summary>
    public void CheckPool(ulong head, IReadOnlyCollection<PoolRow> library, params string[][] poolIds)
    {
        Validate();
        if (poolIds.Length != PqzSchedule.PoolIdGroups) throw new ArgumentException($"{poolIds.Length} groups of pool ids, not {PqzSchedule.PoolIdGroups}");
        HashSet<(int, string, int)> lib = library.Select(r => (r.Op, Convert.ToHexStringLower(r.Id), r.StmtLen)).ToHashSet();
        int first = 0;
        for (int i = 0; i < Schedules.Count; i++) if (Schedules[i].Timestamp <= head + 1) first = i;
        bool held = false;
        for (int i = 0; i < Schedules.Count; i++)
        {
            PqzSchedule s = Schedules[i];
            HashSet<(int, string, int)> rows = s.Pqz.Where(r => PqzSchedule.IsPoolOp(r.Op))
                .Select(r => (r.Op, Convert.ToHexStringLower(r.Id), r.StmtLen)).ToHashSet();
            bool complete = poolIds[0].Length > 0 && lib.Count > 0 && s.PoolSelftestGas is not null && s.MerklePrices.All(p => p is not null) && lib.IsSubsetOf(rows);
            s.PoolComplete = complete;
            if (i >= first)
            {
                string at = $"engine.Pqz schedule {s.Timestamp}";
                foreach (PqzRow r in s.Pqz)
                {
                    string id = Convert.ToHexStringLower(r.Id);
                    // the group the id is of, and the op's: -1 for an ordinary one
                    if (Array.FindIndex(poolIds, g => Array.IndexOf(g, id) >= 0) != PqzSchedule.PoolIdGroup(r.Op))
                    {
                        string[] g = [.. poolIds.Select(x => string.Join(", ", x))];
                        throw new ArgumentException($"{at}: row op {r.Op} id {id}: a pool op (8 .. 12, 14) takes exactly the pool ids ({g[0]}), op 17 exactly the tax pool ids ({g[1]}), ops 20 and 21 exactly the second auditor's pool ids ({g[2]}), op 22 exactly the second auditor's tax pool ids ({g[3]})");
                    }
                }
                // PQP-0051 with PQP-0054: the schedule mentions the pool
                bool holds = rows.Count > 0 || s.PoolSelftestGas is not null || s.MerklePrices.Any(p => p is not null);
                if (poolIds[0].Length == 0 && holds)
                    throw new ArgumentException($"{at}: pool rows, poolSelftestGas or an op 13 price at a set without a pool");
                if (holds && !complete)
                    throw new ArgumentException($"{at}: pool rows, poolSelftestGas or an op 13 price without the complete row set ({rows.Count} of the library's {lib.Count} rows, poolSelftestGas {s.PoolSelftestGas?.ToString() ?? "absent"}, {string.Join(", ", PqzSchedule.MerkleFields.Zip(s.MerklePrices, (f, p) => $"{f} {p?.ToString() ?? "absent"}"))})");
                if (held && !complete)
                    throw new ArgumentException($"{at}: drops the pool rows an earlier schedule holds (R2-X-1)");
            }
            held |= complete;
        }
    }

    /// <summary>fndsa-precompile FP-4 and FP-13 (e), each an exception (the plugin's PQZ-REFUSE), over the whole list in
    /// timestamp order, whatever the head (a restart past a transition included): a key is activated from the first
    /// schedule that carries it, and every later schedule is checked against the one before it. Keep: a later schedule
    /// without an activated optional key (<c>mldsa87Gas</c>, <c>fndsa512Gas</c>, <c>fndsa1024Gas</c>) is
    /// <c>PQ_KEY_DROPPED &lt;key&gt; &lt;timestamp&gt;</c> (<c>mldsa44Gas</c> and <c>mldsa65Gas</c> are required fields: their
    /// absence fails deserialization first). No rise (§0 item 5): a later price above the earlier one, for each of the
    /// five keys, is <c>PQ_PRICE_RAISED &lt;key&gt; &lt;timestamp&gt; &lt;old&gt; &lt;new&gt;</c>; a lower one is allowed. The same two
    /// rules for <c>fndsaMulti</c> (CTR-PQZ-0052, 0053, review B-1): dropped, <c>PQ_KEY_DROPPED fndsaMulti</c>; a row
    /// raised, <c>PQ_PRICE_RAISED fndsaMulti[k=&lt;k&gt;]</c>; the self-test price raised,
    /// <c>PQ_PRICE_RAISED fndsaMultiSelftestGas</c> (<see cref="PqzSchedule.KeptPrices"/>). The placeholder (spec §9
    /// item 21): <c>fndsaMulti[k=10]</c> at exactly <see cref="PlaceholderRow"/>, in any schedule of the list, is
    /// <c>PQ_PLACEHOLDER_ROW fndsaMulti[k=10]</c>, as <c>chain/patch-chainspec.py</c> refuses it; parsing does not refuse
    /// it, so a test can load a fixture that holds it.</summary>
    public void CheckKeys()
    {
        Validate();
        foreach (PqzSchedule s in Schedules)
            if (s.FnDsaMulti is not null && s.FnDsaMultiGas(FnDsaMultiPrecompile.MaxK) == PlaceholderRow)
                throw new ArgumentException($"PQ_PLACEHOLDER_ROW fndsaMulti[k=10] 0x{s.Timestamp:x}: {PlaceholderRow} is the test fixtures' placeholder, never a price (spec §9 item 21)");
        for (int i = 1; i < Schedules.Count; i++)
        {
            var was = Schedules[i - 1].KeptPrices;
            var now = Schedules[i].KeptPrices;
            string at = $"0x{Schedules[i].Timestamp:x}";
            for (int k = 0; k < was.Length; k++)
            {
                if (was[k].Price is not { } old) continue;
                if (now[k].Price is not { } price)
                    throw new ArgumentException($"PQ_KEY_DROPPED {was[k].Key} {at}: the schedule before carries it ({old}); an activated key stays in every later schedule (fndsa-precompile FP-4)");
                if (price > old)
                    throw new ArgumentException($"PQ_PRICE_RAISED {was[k].Name} {at} {old} {price}: a later price is at most the earlier one (fndsa-precompile FP-4, §0 item 5)");
            }
        }
    }

    /// <summary>The test fixtures' <c>fndsaMulti[k=10]</c> (spec §9 item 21): no chainspec starts with it.</summary>
    public const long PlaceholderRow = 8_000_000;

    /// <summary>The schedule in force at <paramref name="timestamp"/>: the last one whose timestamp is ≤ it; null before
    /// the first.</summary>
    public PqzSchedule? ScheduleAt(ulong? timestamp)
    {
        Validate();
        PqzSchedule? active = null;
        foreach (PqzSchedule s in Schedules)
            if (timestamp is { } t && s.Timestamp <= t) active = s;
        return active;
    }

    private ulong _genesisTimestamp;

    /// <summary>ChainSpecLoader calls this after it loaded the genesis and before any spec provider asks
    /// <see cref="AddTransitions"/>: keeps the genesis timestamp.</summary>
    public void ApplyToChainSpec(ChainSpec chainSpec) => _genesisTimestamp = chainSpec.Genesis?.Timestamp ?? 0;

    public void AddTransitions(SortedSet<ulong> blockNumbers, SortedSet<ulong> timestamps)
    {
        Validate();
        // a schedule at or before the genesis timestamp (active from block 0) is not a fork (EIP-2124, review 3w T-38;
        // Nethermind skips its own *TransitionTimestamp values the same way); the block-number releases carry it
        foreach (PqzSchedule s in Schedules)
            if (s.Timestamp > _genesisTimestamp) timestamps.Add(s.Timestamp);
    }

    public void ApplyToReleaseSpec(ReleaseSpec spec, ulong startBlock, ulong? startTimestamp)
    {
        if (spec is not PqzReleaseSpec pqz)
            throw new InvalidOperationException(
                $"engine.Pqz is present but the release spec is {spec.GetType().FullName}, not PqzReleaseSpec: another ISpecProvider won the registration (fail closed)");
        pqz.ActiveSchedule = ScheduleAt(startTimestamp);
    }
}

/// <summary>One gas schedule (P6f D2 / D6): from <see cref="Timestamp"/> on, the PQZ rows are the allowlist.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class PqzSchedule
{
    public required ulong Timestamp { get; init; }
    public required List<PqzRow> Pqz { get; init; }
    public required long SelftestGas { get; init; }
    public required long MlDsa44Gas { get; init; }
    public required long MlDsa65Gas { get; init; }
    /// <summary>Optional (CTR-UA-0039 Q4): absent ⇒ <c>MLDSA87</c> is inactive under this schedule; present ⇒ ≥ EIP-8355's base.</summary>
    public long? MlDsa87Gas { get; init; }
    /// <summary>Optional (fndsa-precompile FP-4), as <see cref="MlDsa87Gas"/>: absent ⇒ <c>FNDSA512</c> / <c>FNDSA1024</c> is
    /// inactive under this schedule; present ⇒ a positive integer. The same in every set's schedule.</summary>
    public long? FnDsa512Gas { get; init; }
    public long? FnDsa1024Gas { get; init; }
    /// <summary>Optional (PQP-0051): op 15's fixed price under a schedule holding the complete pool row set
    /// (<see cref="PoolComplete"/>); the start-up check refuses it without that set.</summary>
    public long? PoolSelftestGas { get; init; }
    /// <summary>Optional (PQP-0051 with PQP-0054): op 13's four fixed prices, one per mode and <c>hashMatrix</c>, outside the
    /// row table; each positive; all four belong to the complete pool set (<see cref="PoolComplete"/>).</summary>
    public long? PoolAppendMdsGas { get; init; }
    public long? PoolAppendP2Gas { get; init; }
    public long? PoolPathMdsGas { get; init; }
    public long? PoolPathP2Gas { get; init; }
    /// <summary>Optional (CTR-PQZ-0053): the <c>FNDSA_MULTI</c> rows <c>[{k, gas}]</c>, <c>k</c> = 3 .. 10 each once, with
    /// <see cref="FnDsaMultiSelftestGas"/>; both or neither (<see cref="Validate"/>). Absent ⇒ the address is inactive.</summary>
    public List<FnDsaMultiRow>? FnDsaMulti { get; init; }
    public long? FnDsaMultiSelftestGas { get; init; }

    private long[]? _multi;

    /// <summary><c>row[k]</c> of <see cref="FnDsaMulti"/>; only under a schedule that carries it.</summary>
    public long FnDsaMultiGas(int k) => _multi![k - FnDsaMultiPrecompile.MinK];

    /// <summary>The smallest <c>FNDSA_MULTI</c> row: the price of its miss.</summary>
    [JsonIgnore] public long FnDsaMultiMinGas { get; private set; }

    /// <summary>The five PQ verify price fields' chainspec names (fndsa-precompile FP-4's keep and no-rise rules), in the
    /// order of <see cref="VerifyPrices"/>: the two required ones, then the three optional ones.</summary>
    public static readonly string[] VerifyFields = ["mldsa44Gas", "mldsa65Gas", "mldsa87Gas", "fndsa512Gas", "fndsa1024Gas"];

    [JsonIgnore] public long?[] VerifyPrices => [MlDsa44Gas, MlDsa65Gas, MlDsa87Gas, FnDsa512Gas, FnDsa1024Gas];

    /// <summary>Every price under keep and no rise (<see cref="PqzChainSpecEngineParameters.CheckKeys"/>), in a fixed
    /// order: the five <see cref="VerifyFields"/>, then the eight <c>fndsaMulti</c> rows and
    /// <c>fndsaMultiSelftestGas</c> (CTR-PQZ-0053). <c>Key</c> is the key a drop names, <c>Name</c> the figure a rise
    /// names; null where the schedule does not carry it. Only after <see cref="Validate"/>.</summary>
    [JsonIgnore]
    public (string Key, string Name, long? Price)[] KeptPrices =>
    [
        .. VerifyFields.Zip(VerifyPrices, (f, p) => (f, f, p)),
        .. Enumerable.Range(FnDsaMultiPrecompile.MinK, FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1)
            .Select(k => ("fndsaMulti", $"fndsaMulti[k={k}]", FnDsaMulti is null ? null : (long?)FnDsaMultiGas(k))),
        ("fndsaMulti", "fndsaMultiSelftestGas", FnDsaMultiSelftestGas),
    ];

    /// <summary>The four op 13 price fields' chainspec names, in the order of <see cref="MerklePrices"/>.</summary>
    public static readonly string[] MerkleFields = ["poolAppendMdsGas", "poolAppendP2Gas", "poolPathMdsGas", "poolPathP2Gas"];

    /// <summary>Op 13's four prices, index <c>2·mode + hashMatrix</c>.</summary>
    [JsonIgnore] public long?[] MerklePrices => [PoolAppendMdsGas, PoolAppendP2Gas, PoolPathMdsGas, PoolPathP2Gas];

    /// <summary>PQP-0054, which price an input pays: under a schedule with the complete pool set, <c>u8(13)</c>, a
    /// <c>hashMatrix ≤ 1</c> and a <c>mode ≤ 1</c> select that fixed price; anything else (a shorter input, an unknown
    /// matrix or mode, an incomplete schedule) null, the precompile's miss. Reads the first three bytes only.</summary>
    public long? MerkleGas(ReadOnlySpan<byte> input) =>
        PoolComplete && input.Length >= 3 && input[0] == OpPoolMerkleHash && input[1] <= 1 && input[2] <= 1
            ? MerklePrices[2 * input[2] + input[1]] : null;

    /// <summary>The pool proof ops with rows: exactly 8 .. 12, 14, 17 and 20 .. 22, as <c>stmt</c>'s <c>is_pool_op</c> (PQP-0051:
    /// op 15, the pool self-test, has none, it is priced by <see cref="PoolSelftestGas"/>; op 13 is the Merkle hash, owner
    /// 2026-12-08; op 17 the taxed payout, PPX-0011; ops 20 to 22 the payouts with the second auditor, SAU-0025).</summary>
    public static bool IsPoolOp(int op) => PoolIdGroup(op) >= 0;

    /// <summary>The groups of <see cref="PqzChainSpecEngineParameters.CheckPool"/>'s pool ids, two ids each: the pool's
    /// (ops 8 .. 12, 14), the taxed payout's (17), the second auditor's (20, 21) and the taxed payout's with the second
    /// auditor (22). Its index for <paramref name="op"/>, -1 for an op that is no pool proof op.</summary>
    public static int PoolIdGroup(int op) => op switch { >= 8 and <= 12 or 14 => 0, OpPoolNoteOutTax => 1, 20 or 21 => 2, 22 => 3, _ => -1 };

    public const int PoolIdGroups = 4;

    /// <summary>The taxed payout's op (spec 2026-12-22-pqz-pool-taxed-payment PPX-0011), under the tax pool ids only.</summary>
    public const int OpPoolNoteOutTax = 17;

    /// <summary>PQP-0051's pool self-test op (op 13 until the owner's numbering of 2026-12-08).</summary>
    public const int OpPoolSelftest = 15;

    /// <summary>PQP-0054's Merkle hash op <c>OP_POOL_MERKLE_HASH</c> (owner 2026-12-08): priced by its four fields, never
    /// by a row.</summary>
    public const int OpPoolMerkleHash = 13;

    /// <summary>Whether this schedule holds every row of the library's pool table and <see cref="PoolSelftestGas"/>
    /// (set by <see cref="PqzChainSpecEngineParameters.CheckPool"/> at start-up; false until then): op 15 answers
    /// only then, else <c>…00</c> at a miss's price.</summary>
    [JsonIgnore] public bool PoolComplete { get; internal set; }

    private Dictionary<(byte, uint, string, int, int), long>? _rows;

    /// <summary>The smallest row's gas: the price of a miss (D6).</summary>
    [JsonIgnore] public long MinGas { get; private set; }

    public void Validate()
    {
        if (Pqz is null || Pqz.Count == 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: no pqz rows");
        Dictionary<(byte, uint, string, int, int), long> rows = [];
        foreach (PqzRow r in Pqz)
        {
            if (r is null) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: null row");
            if (r.Op is < 1 or > 255 || r.Op == OpPoolMerkleHash || r.Op == 6 || r.Op == OpPoolSelftest) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: op {r.Op} (1..255, not 6, {OpPoolMerkleHash} or {OpPoolSelftest})");
            if (r.Id is null || r.Id.Length != 32) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: id must be 32 bytes");
            if (r.StmtLen <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: stmtLen {r.StmtLen}");
            if (r.Gas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: gas {r.Gas}");
            if (r.Op == OpMulti
                    ? r.Legs is not (>= 1 and <= 255) || r.AuditorOn is not (0 or 1)
                    : r.Legs is not null || r.AuditorOn is not null)
                throw new ArgumentException($"engine.Pqz schedule {Timestamp}: op {r.Op} row needs legs (1..255) and auditorOn (0 / 1) iff op is 7");
            if (!rows.TryAdd(Key((byte)r.Op, (uint)r.StmtLen, r.Id, r.Legs ?? 0, r.AuditorOn ?? 0), r.Gas))
                throw new ArgumentException($"engine.Pqz schedule {Timestamp}: duplicate row op {r.Op} stmtLen {r.StmtLen} id {Convert.ToHexString(r.Id)} legs {r.Legs} auditorOn {r.AuditorOn}");
        }
        if (SelftestGas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: selftestGas {SelftestGas}");
        if (PoolSelftestGas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: poolSelftestGas {PoolSelftestGas}");
        for (int i = 0; i < MerkleFields.Length; i++)
            if (MerklePrices[i] <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: {MerkleFields[i]} {MerklePrices[i]} (positive)");
        if (MlDsa44Gas < MlDsa.Base44) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: mldsa44Gas {MlDsa44Gas} < EIP-8355's {MlDsa.Base44}");
        if (MlDsa65Gas < MlDsa.Base65) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: mldsa65Gas {MlDsa65Gas} < EIP-8355's {MlDsa.Base65}");
        if (MlDsa87Gas < MlDsa.Base87) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: mldsa87Gas {MlDsa87Gas} < EIP-8355's {MlDsa.Base87}");
        if (FnDsa512Gas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsa512Gas {FnDsa512Gas} (positive)");
        if (FnDsa1024Gas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsa1024Gas {FnDsa1024Gas} (positive)");
        if ((FnDsaMulti is null) != (FnDsaMultiSelftestGas is null))
            throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsaMulti and fndsaMultiSelftestGas come together (CTR-PQZ-0053)");
        if (FnDsaMulti is not null)
        {
            const int n = FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1;
            long[] m = new long[n];
            foreach (FnDsaMultiRow r in FnDsaMulti)
            {
                if (r is null || r.K is < FnDsaMultiPrecompile.MinK or > FnDsaMultiPrecompile.MaxK || r.Gas <= 0 || m[r.K - FnDsaMultiPrecompile.MinK] != 0)
                    throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsaMulti row {(r is null ? "null" : $"k {r.K} gas {r.Gas}")} (k 3 .. 10 each once, gas positive)");
                m[r.K - FnDsaMultiPrecompile.MinK] = r.Gas;
            }
            if (FnDsaMulti.Count != n) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsaMulti holds {FnDsaMulti.Count} rows, not the {n} of k 3 .. 10");
            if (FnDsaMultiSelftestGas <= 0) throw new ArgumentException($"engine.Pqz schedule {Timestamp}: fndsaMultiSelftestGas {FnDsaMultiSelftestGas} (positive)");
            FnDsaMultiMinGas = m.Min();
            _multi = m;
        }
        MinGas = Pqz.Min(r => r.Gas);
        _rows = rows;
    }

    /// <summary>op 7 (P6-ANON, plan D19): its rows add (M, auditorOn), because the length alone does not fix the shape
    /// ((1, on) and (2, off) are both 83,072 B).</summary>
    public const int OpMulti = 7;
    /// <summary>input offsets (5 + statement offset) of op 7's header words M (320) and auditorOn (448)</summary>
    private const int LegsWord = 5 + 320, AuditorWord = 5 + 448;

    private static (byte, uint, string, int, int) Key(byte op, uint stmtLen, ReadOnlySpan<byte> id, int legs, int aud) =>
        (op, stmtLen, Convert.ToHexString(id), legs, aud);

    /// <summary>A 32-byte big-endian word &lt; 256 as its value, else -1 (no row matches -1).</summary>
    private static int SmallWord(ReadOnlySpan<byte> w)
    {
        for (int i = 0; i < 31; i++) if (w[i] != 0) return -1;
        return w[31];
    }

    /// <summary>The row of <paramref name="input"/> = (op = input[0], stmtLen = be32(input[1..5]), id = input[37..69];
    /// op 7 also M = header word 320 and auditorOn = word 448, read without validation: pqz-ffi decides validity), or
    /// null (short input, or no such row). Reads nothing else; never throws.</summary>
    public long? RowGas(ReadOnlySpan<byte> input)
    {
        if (input.Length < 69 || _rows is null) return null;
        uint len = (uint)(input[1] << 24 | input[2] << 16 | input[3] << 8 | input[4]);
        int legs = 0, aud = 0;
        if (input[0] == OpMulti)
        {
            if (input.Length < AuditorWord + 32) return null;
            (legs, aud) = (SmallWord(input.Slice(LegsWord, 32)), SmallWord(input.Slice(AuditorWord, 32)));
        }
        return _rows.TryGetValue(Key(input[0], len, input[37..69], legs, aud), out long g) ? g : null;
    }

    public override string ToString() =>
        $"{{ts {Timestamp}, rows {Pqz.Count} [{string.Join(", ", Pqz.Select(r => $"op{r.Op}/{Convert.ToHexString(r.Id)[..8].ToLowerInvariant()}/{r.StmtLen}{(r.Legs is { } m ? $"/M{m}{(r.AuditorOn == 1 ? "a" : "")}" : "")}={r.Gas}"))}], selftest {SelftestGas}{(PoolSelftestGas is { } pg ? $", poolSelftest {pg}" : "")}{(MerklePrices.Any(p => p is not null) ? $", op13 [{string.Join(", ", MerklePrices.Select(p => p?.ToString() ?? "-"))}]" : "")}, mldsa44 {MlDsa44Gas}, mldsa65 {MlDsa65Gas}{(MlDsa87Gas is { } g87 ? $", mldsa87 {g87}" : "")}{(FnDsa512Gas is { } f9 ? $", fndsa512 {f9}" : "")}{(FnDsa1024Gas is { } f10 ? $", fndsa1024 {f10}" : "")}{(FnDsaMulti is not null ? $", fndsaMulti [{string.Join(", ", FnDsaMulti.OrderBy(r => r.K).Select(r => $"k{r.K}={r.Gas}"))}] selftest {FnDsaMultiSelftestGas}" : "")}}}";
}

/// <summary>One <c>FNDSA_MULTI</c> row (CTR-PQZ-0053): the price at padded size <c>2^k</c>.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class FnDsaMultiRow
{
    public required int K { get; init; }
    public required long Gas { get; init; }
}

/// <summary>One row of the library's pool length table (<c>pqz_pool_rows</c>, pqz_ffi.h): op, id, statement length.</summary>
public sealed record PoolRow(int Op, byte[] Id, int StmtLen);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class PqzRow
{
    public required int Op { get; init; }
    public required byte[] Id { get; init; }
    public required int StmtLen { get; init; }
    public required long Gas { get; init; }
    /// <summary>op 7 only (required there, absent otherwise): M and auditorOn of the shape (plan D19)</summary>
    public int? Legs { get; init; }
    public int? AuditorOn { get; init; }
    /// <summary>Optional, read by no price: a provisional row's rule (plan 2026-12-22-pqz-taxed-payment B1, controller call
    /// 2026-12-24: an op priced from its nearest built op, no timing run), carried so the word stays with the figure in every
    /// file that holds it. The node starts on such a row and names it in one warning (<see cref="PqzStartupCheck.ProvisionalRows"/>);
    /// <c>chain/patch-chainspec.py</c> writes it into a testnet reset only.</summary>
    public string? Provisional { get; init; }
}
