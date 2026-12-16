using System.Collections.Frozen;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Specs;

namespace Nethermind.Pqz;

/// <summary>P6f D1 / R2: the release spec with the active PQZ schedule; from the first schedule's timestamp the three
/// addresses join the precompile set together, <c>MLDSA87</c> from the first schedule that carries <c>mldsa87Gas</c>, and
/// <c>FNDSA512</c> / <c>FNDSA1024</c> from the first that carries <c>fndsa512Gas</c> / <c>fndsa1024Gas</c> (fndsa-precompile FP-4), <c>FNDSA_MULTI</c> from the first that carries
/// <c>fndsaMulti</c> (CTR-PQZ-0052).
/// Nethermind 2.2.0's own <c>IReleaseSpec.Precompiles</c> / <c>IsPrecompile</c> serve the set built here: the addresses
/// are 32-bit numbers (<see cref="PqzAddresses"/>), and a number of 64 or more is looked up in the set itself. (The
/// re-implementation of those two members for the retired <c>0x5caa5000…</c> addresses, which that index refused, is gone
/// since review 3w T-21; the spec tests pass without it.)</summary>
public class PqzReleaseSpec : ReleaseSpec
{
    /// <summary>Null before the first schedule's timestamp.</summary>
    public PqzSchedule? ActiveSchedule { get; set; }

    // every precompile set built here, keyed by the set object, so the precompiles find the schedule through any
    // ReleaseSpecDecorator (they forward Precompiles unchanged, but are not PqzReleaseSpec)
    private static readonly ConditionalWeakTable<FrozenSet<AddressAsKey>, PqzSchedule> BySet = new();

    public override FrozenSet<AddressAsKey> BuildPrecompilesCache()
    {
        FrozenSet<AddressAsKey> stock = base.BuildPrecompilesCache();
        if (ActiveSchedule is null) return stock;
        HashSet<AddressAsKey> set = [.. stock, PqzAddresses.Pqz, PqzAddresses.MlDsa44, PqzAddresses.MlDsa65];
        if (ActiveSchedule.MlDsa87Gas is not null) set.Add(PqzAddresses.MlDsa87); // CTR-UA-0039 Q4: with the schedule that carries the key
        if (ActiveSchedule.FnDsa512Gas is not null) set.Add(PqzAddresses.FnDsa512); // fndsa-precompile FP-4: likewise
        if (ActiveSchedule.FnDsa1024Gas is not null) set.Add(PqzAddresses.FnDsa1024);
        if (ActiveSchedule.FnDsaMulti is not null) set.Add(PqzAddresses.FnDsaMulti); // CTR-PQZ-0052: likewise, with its rows
        FrozenSet<AddressAsKey> frozen = set.ToFrozenSet();
        BySet.AddOrUpdate(frozen, ActiveSchedule);
        return frozen;
    }

    /// <summary>The schedule a precompile runs under; null ⇒ the precompile fails closed (never happens when the
    /// address is in the set, which only this class adds).</summary>
    public static PqzSchedule? ScheduleOf(IReleaseSpec spec) =>
        spec is PqzReleaseSpec p ? p.ActiveSchedule : BySet.TryGetValue(spec.Precompiles, out PqzSchedule? s) ? s : null;
}
