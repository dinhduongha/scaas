// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool (pqz-pool L3 Task 23, PQP-0115): ua-rs's PQZ pool command door through libscaas_ua_c, apart from the Zether
// pool's (Wallet.cs). One JSON command per call (PqzPool.Commands lists them with their doors and key handles); keys, signers
// and view-key bytes are never command fields. No cryptography here. UNAUDITED.
using System.Runtime.InteropServices;
using System.Text;

namespace Scaas.Ua;

internal sealed class PqzPoolSpendHandle : UaHandle
{
    protected override void Free(IntPtr p) => Native.scaas_ua_pqz_pool_spend_free(p);
}

internal sealed class PqzPoolViewHandle : UaHandle
{
    protected override void Free(IntPtr p) => Native.scaas_ua_pqz_pool_view_free(p);
}

internal sealed class PqzScopedHandle : UaHandle
{
    protected override void Free(IntPtr p) => Native.scaas_ua_pqz_scoped_key_free(p);
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PqzPoolHandlesC
{
    public IntPtr* Signers;
    public nuint NSigners;
    public IntPtr UaKey, PqzKey, AuditorKey, PaymentKemKey;
}

internal static unsafe partial class Native
{
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_commands(byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_wallet_pqz_pool_spend(WalletHandle w, byte* ua, out PqzPoolSpendHandle s);
    [DllImport(L)] internal static extern void scaas_ua_pqz_pool_spend_free(IntPtr s);
    [DllImport(L)] internal static extern int scaas_ua_wallet_pqz_scoped_key(WalletHandle w, uint account, uint index, byte* ua, ushort kind, byte* chainUid, byte* token, ulong version, out PqzScopedHandle k);
    [DllImport(L)] internal static extern int scaas_ua_pqz_scoped_key_public(PqzScopedHandle k, byte* o, ref nuint n);
    [DllImport(L)] internal static extern void scaas_ua_pqz_scoped_key_free(IntPtr k);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_call(byte* cmd, byte* req, PqzPoolHandlesC* h, byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_spend_call(PqzPoolSpendHandle s, byte* cmd, byte* req, PqzPoolHandlesC* h, byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_view_call(PqzPoolViewHandle v, byte* cmd, byte* req, PqzPoolHandlesC* h, byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_view_import(WalletHandle w, byte* key, nuint keyLen, byte* req, out PqzPoolViewHandle v, byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_spend_view_key_export(PqzPoolSpendHandle s, byte* req, byte* o, ref nuint n);
    [DllImport(L)] internal static extern int scaas_ua_pqz_pool_view_view_key_export(PqzPoolViewHandle v, byte* req, byte* o, ref nuint n);
    [DllImport(L)] internal static extern void scaas_ua_pqz_pool_view_free(IntPtr v);
}

public sealed unsafe partial class Wallet
{
    /// <summary>The PQZ pool's spend handle of <paramref name="ua32"/>, one for every chain and token: <c>poolSeed</c> stays in
    /// the wallet's store.</summary>
    public PqzPoolSpend PqzPoolSpend(byte[] ua32)
    {
        using var a = new Args();
        UaLib.Check(Native.scaas_ua_wallet_pqz_pool_spend(H, a.Sized(ua32, 32, "ua32"), out var s));
        return new PqzPoolSpend(s);
    }

    /// <summary>The PQZ key of an OFFCHAIN scope: the holder <paramref name="ua32"/> of <paramref name="kind"/> (an msig's is refused) on
    /// <paramref name="chainUid32"/>, of
    /// <paramref name="token20"/> or (null) shared by the chain's tokens, at key <paramref name="version"/>.</summary>
    public PqzScopedKey PqzScopedKey(uint account, uint index, byte[] ua32, ushort kind, byte[] chainUid32, byte[]? token20, ulong version)
    {
        using var a = new Args();
        var t = token20 is null ? null : a.Sized(token20, 20, "token20");
        UaLib.Check(Native.scaas_ua_wallet_pqz_scoped_key(H, account, index, a.Sized(ua32, 32, "ua32"), kind, a.Sized(chainUid32, 32, "chainUid32"), t, version, out var k));
        return new PqzScopedKey(k);
    }

    /// <summary>A PQZ pool view key's import: <paramref name="key"/> its bytes (a secret the caller wipes; never in the JSON)
    /// and <paramref name="request"/> <c>{ua, chainUid, records, readsAgreed}</c>: the viewing handle and the JSON
    /// answer.</summary>
    public (PqzPoolView View, string Answer) PqzPoolViewImport(byte[] key, string request)
    {
        using var a = new Args();
        var buf = new byte[UaLib.PqzOutMax];
        nuint n = UaLib.PqzOutMax;
        PqzPoolViewHandle v;
        fixed (byte* k = key)
        fixed (byte* o = buf) UaLib.Check(Native.scaas_ua_pqz_pool_view_import(H, k, (nuint)key.Length, a.Str(request), out v, o, ref n));
        return (new PqzPoolView(v), Encoding.UTF8.GetString(buf, 0, (int)n - 1));
    }
}

/// <summary>The handles a PQZ pool command may use, each null when the command takes none: <c>Signers</c> the keys a command's
/// <c>by</c> names by position, a UA key, a PQZ key, the auditor's scoped key, a payment KEM key.</summary>
public sealed record PqzPoolHandles(IReadOnlyList<WalletKey>? Signers = null, WalletKey? UAKey = null, PqzKey? PqzKey = null,
    PqzScopedKey? AuditorKey = null, PaymentKemKey? PaymentKemKey = null);

/// <summary>The PQZ pool's command list and free door (JSON in and out). UNAUDITED.</summary>
public static unsafe class PqzPool
{
    internal delegate int DoorFn(byte* cmd, byte* req, PqzPoolHandlesC* h, byte* o, ref nuint n);

    /// <summary>A view key's export buffer (SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX).</summary>
    public const int ViewKeyMax = 78342;

    /// <summary>The commands, JSON <c>[{name, doors, keys, fields}]</c>.</summary>
    public static string Commands()
    {
        UaLib.Load();
        return UaLib.OutStr(1 << 16, (o, ref n) => Native.scaas_ua_pqz_pool_commands(o, ref n));
    }

    /// <summary>A free command (door 1): its JSON answer.</summary>
    public static string Call(string cmd, string request, PqzPoolHandles? h = null)
    {
        UaLib.Load();
        return Run(null, cmd, request, h, (c, r, hc, o, ref n) => Native.scaas_ua_pqz_pool_call(c, r, hc, o, ref n));
    }

    internal static string Run(SafeHandle? lead, string cmd, string request, PqzPoolHandles? h, DoorFn f)
    {
        SafeHandle?[] slots = [lead, h?.UAKey?.H, h?.PqzKey?.H, h?.AuditorKey?.H, h?.PaymentKemKey?.H];
        return Pool.Run(slots, h?.Signers, cmd, request, UaLib.PqzOutMax, (c, r, ps, signers, n, o, ref on) =>
        {
            var hc = new PqzPoolHandlesC { Signers = signers, NSigners = n, UaKey = ps[1], PqzKey = ps[2], AuditorKey = ps[3], PaymentKemKey = ps[4] };
            return f(c, r, &hc, o, ref on);
        });
    }
}

/// <summary>The PQZ pool's spend handle (<see cref="Wallet.PqzPoolSpend"/>): <c>poolSeed</c> stays in the wallet's store.</summary>
public sealed unsafe class PqzPoolSpend : IDisposable
{
    internal readonly PqzPoolSpendHandle H;
    internal PqzPoolSpend(PqzPoolSpendHandle h) => H = h;
    public void Dispose() => H.Dispose();

    /// <summary>A spend command (door 2): its JSON answer.</summary>
    public string Call(string cmd, string request, PqzPoolHandles? h = null) =>
        PqzPool.Run(H, cmd, request, h, (c, r, hc, o, ref n) => Native.scaas_ua_pqz_pool_spend_call(H, c, r, hc, o, ref n));

    /// <summary>A view key's bytes (<c>poolViewKeyExport</c>'s fields, <c>confirmed</c> the terms <see cref="Call"/> showed): a
    /// pinned array the caller wipes.</summary>
    public byte[] ViewKeyExport(string request) =>
        Pool.ViewKey(request, (r, o, ref n) => Native.scaas_ua_pqz_pool_spend_view_key_export(H, r, o, ref n), PqzPool.ViewKeyMax);
}

/// <summary>A viewing handle of the PQZ pool (<see cref="Wallet.PqzPoolViewImport"/>): no proving and no signing call.</summary>
public sealed unsafe class PqzPoolView : IDisposable
{
    internal readonly PqzPoolViewHandle H;
    internal PqzPoolView(PqzPoolViewHandle h) => H = h;
    public void Dispose() => H.Dispose();

    /// <summary>A viewing command (doors 4 and 8, as the handle's tier allows): its JSON answer.</summary>
    public string Call(string cmd, string request, PqzPoolHandles? h = null) =>
        PqzPool.Run(H, cmd, request, h, (c, r, hc, o, ref n) => Native.scaas_ua_pqz_pool_view_call(H, c, r, hc, o, ref n));

    /// <summary>A view key below this handle's tier, as <see cref="PqzPoolSpend.ViewKeyExport"/>.</summary>
    public byte[] ViewKeyExport(string request) =>
        Pool.ViewKey(request, (r, o, ref n) => Native.scaas_ua_pqz_pool_view_view_key_export(H, r, o, ref n), PqzPool.ViewKeyMax);
}

/// <summary>A PQZ key of an OFFCHAIN scope (<see cref="Wallet.PqzScopedKey"/>), the auditor's key <c>poolLinkRead</c> takes: the
/// secret stays in the wallet's store.</summary>
public sealed unsafe class PqzScopedKey : IDisposable
{
    internal readonly PqzScopedHandle H;
    internal PqzScopedKey(PqzScopedHandle h) => H = h;
    public void Dispose() => H.Dispose();

    public byte[] PublicKey() => UaLib.Out(32 << 10, (o, ref n) => Native.scaas_ua_pqz_scoped_key_public(H, o, ref n));
}
