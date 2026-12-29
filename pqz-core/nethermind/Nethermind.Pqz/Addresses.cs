using Nethermind.Core;

namespace Nethermind.Pqz;

/// <summary>32-bit form (spec 2026-10-20 §12 item 9, plan 5h Task 8d; were P6f D3's <c>0x5caa5000…0f01</c> / <c>…0012</c>
/// / <c>…0013</c>): above 0xffff (outside EIP-1352), outside RIP-7587 and the L2 system ranges; <c>5caa</c> ≈ SCaaS, low
/// bytes = the old <c>0x…0F01</c> and EIP-8355's own 0x12 / 0x13. Same addresses on every chain that activates PQZ.</summary>
public static class PqzAddresses
{
    public static readonly Address Pqz = new("0x000000000000000000000000000000005caa0f01");
    public static readonly Address MlDsa44 = new("0x000000000000000000000000000000005caa0012");
    public static readonly Address MlDsa65 = new("0x000000000000000000000000000000005caa0013");
    /// <summary>CTR-UA-0039 (owner 2026-11-04): EIP-8355's ML-DSA-87 in the same form.</summary>
    public static readonly Address MlDsa87 = new("0x000000000000000000000000000000005caa0014");
    /// <summary>fndsa-precompile FP-2: Falcon-512 and Falcon-1024, the next free addresses after <see cref="MlDsa87"/>.</summary>
    public static readonly Address FnDsa512 = new("0x000000000000000000000000000000005caa0015");
    public static readonly Address FnDsa1024 = new("0x000000000000000000000000000000005caa0016");
    /// <summary>CTR-PQZ-0052 (owner 2026-12-13): <c>FNDSA_MULTI</c>, the Falcon-512 aggregate, beside <see cref="Pqz"/>.</summary>
    public static readonly Address FnDsaMulti = new("0x000000000000000000000000000000005caa0f02");

    /// <summary>fndsa-precompile FP-4's genesis guard: no genesis allocation at any of these (account code there would run
    /// before the precompile activates); <c>patch-chainspec.py</c>'s <c>ADDR</c>.</summary>
    public static readonly Address[] Reserved = [Pqz, MlDsa44, MlDsa65, MlDsa87, FnDsa512, FnDsa1024, FnDsaMulti];
}
