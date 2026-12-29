// The registry's explicit arguments (typed-signing R1 / R1b: TS-D10 … TS-D13; owner KEM rulings 2026-10-31), as clientkeys
// registrationArgs and ua-rs registration_args. RegistryJson gives the named JSON of clientkeys and the node job API.
using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Scaas.Ua;

public static partial class UA
{
    /// <summary>The largest calldata whose EIP-7976 floor (15,000 + 64 per byte) fits the EIP-7825 cap 2^24: 261,909 B.</summary>
    public const int RegisterCalldataLimit = ((1 << 24) - 15_000) / 64;

    /// <summary><c>kemPk = Scheme ‖ MlkemEk ‖ X25519</c> (TS-D11); the empty key is scheme 0, no ek, x25519 0.</summary>
    public sealed record KemKey(byte Scheme, byte[] MlkemEk, byte[] X25519);
    /// <summary>The registration's attributes: <c>KemPkHash</c> non-zero is the KEM hash commit (<c>Kem</c> = the scheme only).
    /// <c>PaymentKems</c> (ZAP-0054, Task 25c): the payment KEM entries at registration; RegistrationArgs builds none (L3).</summary>
    public sealed record UAAttrs(
        byte[] PqzKey, byte[] PqzPopHash, KemKey Kem, byte[] KemPkHash, UAPaymentKemAttr[] PaymentKems);
    public sealed record MsigMember(ushort Kind, byte[] Id, ushort Weight);
    /// <summary>CTR-UA-0009 key data, typed (TS-D10).</summary>
    public sealed record MsigStructure(ushort Threshold, MsigMember[] Members);
    public sealed record WebAuthnKey(byte[] X, byte[] Y, byte[] RpIdHash);
    public sealed record MuSig2Key(byte[] AggKey, byte[][] MemberKeys);
    public sealed record FrostMember(byte[][] Commitments, byte[] R, byte[] Z);
    /// <summary>One member of a BlsMultiKey (spec 2026-11-19-bls12381-multi §2): its G2 key (256 B, EIP-2537) and weight.</summary>
    public sealed record BlsMultiMember(byte[] Key, ushort Weight);
    /// <summary>The typed key of 0x0121: apk, threshold, the members sorted by key.</summary>
    public sealed record BlsMultiKey(byte[] AggKey, ushort Threshold, BlsMultiMember[] Members);
    public sealed record FrostKey(byte[] GroupKey, ushort Threshold, FrostMember[] Members);
    /// <summary>One signature of a member of an inner msig: its slot there. No list of its own: a third level has no form.</summary>
    public sealed record InnerSig(ushort Index, byte[] Sig);
    /// <summary>One msig slot's signature: a signing member <c>Sig</c>, <c>Members</c> empty; an msig member <c>Members</c>, <c>Sig</c> empty.</summary>
    public sealed record MemberSig(ushort Index, InnerSig[] Members, byte[] Sig);

    /// <summary><c>UASig</c> of requireAuthorized / setKemKey / setPqzKey (TS-D12): native — signature; a derived single key — keyData
    /// (empty for the stored kinds) + signature; an msig — members. A portable record's signature never has keyData.</summary>
    public sealed class UASig(byte[]? keyData = null, byte[]? signature = null, MemberSig[]? members = null)
    {
        public byte[] KeyData { get; } = keyData ?? [];
        public byte[] Signature { get; } = signature ?? [];
        public MemberSig[] Members { get; } = members ?? [];
    }

    /// <summary>One payment KEM entry of <see cref="UAAttrs"/> (ZAP-0054): a family's KEM key at a version, signed by the
    /// subject.</summary>
    public sealed record UAPaymentKemAttr(byte Family, ulong Version, KemKey Kem, UASig Sig);

    public sealed record SetKemKeyArgs(byte[] UA, ulong Version, KemKey Kem, UASig Sig)
    {
        /// <summary>The ABI calldata length of setKemKey (selector included).</summary>
        public int CalldataLength() => 4 + 128 + KemLen(Kem) + UASigLen(Sig);
    }

    public sealed record SetPqzKeyArgs(byte[] UA, byte[] PqzKey, byte[] PqzPopHash, UASig Sig);
    /// <summary>Group 3g: <c>setPqzKey(ua, version, pqzKey, pqzPopHash, sig)</c>; version 0 is <see cref="SetPqzKeyArgs"/>' row.</summary>
    public sealed record SetPqzKeyVersionArgs(byte[] UA, ulong Version, byte[] PqzKey, byte[] PqzPopHash, UASig Sig);

    /// <summary>One registry call: register (Kind, KeyData), registerMsig (Structure), registerWebAuthn (Key) or registerMuSig2 /
    /// registerFrost (Kind, Key). <c>Pop</c>: byte[], or MemberSig[] for registerMsig.</summary>
    public sealed record RegisterArgs(string Entry, ushort? Kind, byte[]? KeyData, MsigStructure? Structure, object? Key, UAAttrs Attrs, byte[] PqzPop, object Pop)
    {
        /// <summary>The ABI calldata length of the call (selector included), as clientkeys registryCalldataLength.</summary>
        public int CalldataLength()
        {
            var rest = AttrsLen(Attrs) + TailLen(PqzPop);
            if (Pop is MemberSig[] ms) return 4 + 128 + 96 + 96 * Structure!.Members.Length + rest + MemberSigsLen(ms);
            rest += TailLen((byte[])Pop);
            return Key switch
            {
                WebAuthnKey => 4 + 192 + rest,
                // heads 128; key 96 + aggKey + members (offset, key, weight, key bytes)
                BlsMultiKey k => 4 + 128 + 96 + TailLen(k.AggKey) + 32 + k.Members.Sum(m => 32 + 64 + TailLen(m.Key)) + rest,
                MuSig2Key k => 4 + 160 + 64 + TailLen(k.AggKey) + BytesArrLen(k.MemberKeys) + rest,
                FrostKey k => 4 + 160 + 96 + TailLen(k.GroupKey) + 32 + k.Members.Sum(m => 32 + 96 + BytesArrLen(m.Commitments) + TailLen(m.R)) + rest,
                _ => 4 + 160 + TailLen(KeyData!) + rest,
            };
        }
    }

    static int TailLen(byte[] b) => 32 + (b.Length + 31) / 32 * 32; // a `bytes` tail: length word + padded data
    static int BytesArrLen(byte[][] xs) => 32 + xs.Sum(x => 32 + TailLen(x));
    static int KemLen(KemKey k) => 96 + TailLen(k.MlkemEk);
    // ZAP-0054 (Task 25c): `paymentKems`, a `UAPaymentKemAttr[]` tail: per entry its offset, (family, version, kem, sig)
    // heads, both tails
    static int AttrsLen(UAAttrs a) => 160 + TailLen(a.PqzKey) + KemLen(a.Kem)
        + 32 + a.PaymentKems.Sum(e => 32 + 128 + KemLen(e.Kem) + UASigLen(e.Sig));
    static int UASigLen(UASig s) => 96 + TailLen(s.KeyData) + TailLen(s.Signature) + MemberSigsLen(s.Members);
    static int MemberSigsLen(MemberSig[] ms) => 32 + ms.Sum(m => 32 + 96 + 32 + m.Members.Sum(x => 32 + 64 + TailLen(x.Sig)) + TailLen(m.Sig));

    sealed class HexConverter : JsonConverter<byte[]>
    {
        public override byte[] Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => Convert.FromHexString(r.GetString()![2..]);
        public override void Write(Utf8JsonWriter w, byte[] v, JsonSerializerOptions o) => w.WriteStringValue("0x" + Convert.ToHexStringLower(v));
    }

    static readonly JsonSerializerOptions RegistryJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new HexConverter() },
    };

    /// <summary>The named JSON of any value here: bytes as 0x-hex, numbers as numbers.</summary>
    public static string RegistryJson(object args) => JsonSerializer.Serialize(args, args.GetType(), RegistryJsonOptions);

    /// <summary>Splits an assembled <c>kemPk</c>; null / empty = the empty key; a malformed key is refused as the registry does
    /// (<see cref="KemRecordHash"/>: UAKemScheme, UAKemKeyLength, UAKemCheck).</summary>
    public static KemKey KemKeyOf(byte[]? kemPk)
    {
        var pk = kemPk ?? [];
        if (pk.Length == 0) return new(0, [], new byte[32]);
        KemRecordHash(new byte[32], 0, pk);
        return new(pk[0], pk[1..^32], pk[^32..]);
    }

    /// <summary>Msig key data as its typed structure.</summary>
    public static MsigStructure MsigStructureOf(byte[] keyData)
    {
        var d = keyData;
        Need(d.Length >= 4 && d.Length == 4 + 36 * U16(d, 2), "length");
        return new((ushort)U16(d, 0), [.. Enumerable.Range(0, U16(d, 2)).Select(i => 4 + 36 * i)
            .Select(o => new MsigMember((ushort)U16(d, o), d[(o + 2)..(o + 34)], (ushort)U16(d, o + 34)))]);
    }

    /// <summary>R1b (TS-D13): the typed key of packed key data — WebAuthnKey, MuSig2Key or FrostKey (points of 33 B on secp256k1, 64 B
    /// on bn254); null for any other kind. The registry assembles the same bytes (same id).</summary>
    public static object? TypedKey(ushort kind, byte[] keyData)
    {
        var d = keyData;
        if (kind == 0x0121)
        {
            var m = U16(d, 258);
            Need(d.Length == 260 + 258 * m, "length");
            return new BlsMultiKey(d[..256], (ushort)U16(d, 256),
                [.. Enumerable.Range(0, m).Select(i => 260 + 258 * i).Select(o => new BlsMultiMember(d[o..(o + 256)], (ushort)U16(d, o + 256)))]);
        }
        if (kind == 0x0100)
        {
            Need(d.Length == 96, "length");
            return new WebAuthnKey(d[..32], d[32..64], d[64..]);
        }
        var s = kind switch { 0x0110 or 0x0111 => 33, 0x0112 or 0x0113 => 64, _ => 0 };
        if (s == 0) return null;
        if (kind is 0x0110 or 0x0112)
        {
            var c = U16(d, s);
            Need(d.Length == s + 2 + c * s, "length");
            return new MuSig2Key(d[..s], [.. Enumerable.Range(0, c).Select(i => d[(s + 2 + i * s)..(s + 2 + (i + 1) * s)])]);
        }
        int t = U16(d, s), n = U16(d, s + 2);
        var per = (t + 1) * s + 32;
        Need(d.Length == s + 4 + n * per, "length");
        return new FrostKey(d[..s], (ushort)t, [.. Enumerable.Range(0, n).Select(i => s + 4 + i * per).Select(o => new FrostMember(
            [.. Enumerable.Range(0, t).Select(j => d[(o + j * s)..(o + (j + 1) * s)])], d[(o + t * s)..(o + (t + 1) * s)], d[(o + (t + 1) * s)..(o + per)]))]);
    }

    /// <summary><c>abi.encode(InnerSig[])</c>: what UAMemberSig carries for an msig slot.</summary>
    public static byte[] EncodeInnerSigs(InnerSig[] members)
    {
        var tails = members.Select(m => (byte[])[.. Word(m.Index), .. Word(64), .. Word((ulong)m.Sig.Length), .. m.Sig, .. new byte[-m.Sig.Length & 31]]).ToArray();
        var at = 32UL * (ulong)members.Length;
        var heads = tails.Select(t => { var w = Word(at); at += (ulong)t.Length; return w; }).ToArray();
        return [.. Word(32), .. Word((ulong)members.Length), .. heads.SelectMany(h => h), .. tails.SelectMany(t => t)];
    }

    /// <summary>The MemberSig a copy sends to acceptMembership from the bytes of its UAMemberSig alone, which hash to memberSigHashOf(ua, index) (CTR-UA-0037): an msig slot's stored bytes are
    /// <c>abi.encode(InnerSig[])</c>, canonical, at most 16, followed by that member's version tag (CTR-UA-0074: 8 bytes big-endian, &gt;= 1, when
    /// the length is 8 mod 32), which comes back as its sig; a signing slot's its sig. UAUnauthorized otherwise.</summary>
    public static MemberSig ReplayedMemberSig(byte[] keyData, ushort index, byte[] stored)
    {
        var slots = MsigStructureOf(keyData).Members;
        var refused = new UAException("UAUnauthorized", $"slot {index}");
        if (index >= slots.Length) throw refused;
        if (slots[index].Kind != 0x0120) return new(index, [], stored);
        // CTR-UA-0074: the list followed by the member's version tag (8 bytes big-endian, >= 1) when the length is 8 mod 32
        byte[] tag = [];
        if (stored.Length % 32 == 8)
        {
            (stored, tag) = (stored[..^8], stored[^8..]);
            if (BinaryPrimitives.ReadUInt64BigEndian(tag) == 0) throw refused;
        }
        // no offset, length or index reaches 2^28, so the sums below cannot overflow
        int W(int o)
        {
            if (o + 32 > stored.Length || stored.AsSpan(o, 28).IndexOfAnyExcept((byte)0) >= 0) throw refused;
            var v = BinaryPrimitives.ReadUInt32BigEndian(stored.AsSpan(o + 28));
            return v < 1 << 28 ? (int)v : throw refused;
        }
        var n = W(32);
        if (W(0) != 32 || n > 16) throw refused;
        var members = new InnerSig[n];
        for (var j = 0; j < n; j++)
        {
            var u = 64 + W(64 + 32 * j);
            var i = W(u);
            var o = u + W(u + 32);
            var l = W(o);
            if (i > 0xFFFF || o + 32 + l > stored.Length) throw refused;
            members[j] = new((ushort)i, stored[(o + 32)..(o + 32 + l)]);
        }
        return EncodeInnerSigs(members).SequenceEqual(stored) ? new(index, members, tag) : throw refused;
    }

    /// <summary><c>setKemKey(ua, version, kem, sig)</c>; <paramref name="sig"/> empty for the version-0 hash-commit fill; no key is no call.</summary>
    public static SetKemKeyArgs NewSetKemKeyArgs(byte[] ua, ulong version, byte[]? kemPk, UASig sig) => kemPk is { Length: > 0 }
        ? new(Sized(ua, 32, "ua"), version, KemKeyOf(kemPk), sig)
        : throw new UAException("UAKemKeyLength", "0");

    /// <summary><c>setPqzKey(ua, pqzKey, pqzPopHash, sig)</c>.</summary>
    public static SetPqzKeyArgs NewSetPqzKeyArgs(byte[] ua, byte[] pqzKey, byte[] pqzPopHash, UASig sig) =>
        new(Sized(ua, 32, "ua"), pqzKey, Sized(pqzPopHash, 32, "pqzPopHash"), sig);

    /// <summary>Group 3g: <c>setPqzKey(ua, version, pqzKey, pqzPopHash, sig)</c>.</summary>
    public static SetPqzKeyVersionArgs NewSetPqzKeyVersionArgs(byte[] ua, ulong version, byte[] pqzKey, byte[] pqzPopHash, UASig sig) =>
        new(Sized(ua, 32, "ua"), version, pqzKey, Sized(pqzPopHash, 32, "pqzPopHash"), sig);

    /// <summary>The registry call of a registration (TS-D10 … TS-D13), as clientkeys registrationArgs. The KEM key is version 0 (owner
    /// 2026-10-31): in full, or, only when the full call is over <see cref="RegisterCalldataLimit"/> (X0: PQZH n2560-kmax16384 with a PQZ
    /// key) or <paramref name="kemCommit"/> is true, the hash commit (kem = {scheme, empty, 0}, kemPkHash = keccak256(kemPk)) plus
    /// <c>KemFill</c> = setKemKey(ua, 0, kem, UASig()), open to anyone (the pop signed the same record). <paramref name="kemCommit"/>
    /// false forces the full key. <paramref name="pop"/>: the signer's signature; <paramref name="members"/>: an msig's.</summary>
    public static (RegisterArgs Args, SetKemKeyArgs? KemFill) RegistrationArgs(ushort kind, byte[] keyData, byte[]? pqzKey = null, byte[]? pqzPopHash = null,
        byte[]? pqzPop = null, byte[]? kemPk = null, byte[]? pop = null, MemberSig[]? members = null, bool? kemCommit = null)
    {
        byte[] Or(byte[]? b) => b ?? [];
        if (kemPk is { Length: > 0 } && !IsKemHolder(kind)) throw new UAException("UAKemHolder", $"0x{kind:x4} may not hold a KEM key");
        var popHash = pqzKey is { Length: > 0 } || pqzPopHash is { Length: > 0 } ? ProofHashOf(pqzPop, pqzPopHash) : new byte[32];
        var attrs = new UAAttrs(Or(pqzKey), popHash, KemKeyOf(kemPk), new byte[32], []);
        var key = TypedKey(kind, keyData);
        var (entry, withKind) = kind switch
        {
            0x0120 => ("registerMsig", false),
            0x0100 => ("registerWebAuthn", false),
            0x0121 => ("registerBlsMulti", false),
            0x0110 or 0x0112 => ("registerMuSig2", true),
            0x0111 or 0x0113 => ("registerFrost", true),
            _ => ("register", true),
        };
        var msig = kind == 0x0120;
        var args = new RegisterArgs(entry, withKind ? kind : null, entry == "register" ? keyData : null, msig ? MsigStructureOf(keyData) : null, key,
            attrs, Or(pqzPop), msig ? members ?? [] : Or(pop));
        var full = Or(kemPk);
        if (full.Length == 0 || !(kemCommit ?? args.CalldataLength() > RegisterCalldataLimit)) return (args, null);
        args = args with { Attrs = attrs with { Kem = new(full[0], [], new byte[32]), KemPkHash = Keccak256(full) } };
        return (args, NewSetKemKeyArgs(UAOf(kind, keyData), 0, full, new UASig()));
    }
}
