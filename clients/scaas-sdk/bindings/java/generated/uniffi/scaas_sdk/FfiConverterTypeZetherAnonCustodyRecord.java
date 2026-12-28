package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodyRecord implements FfiConverterRustBuffer<ZetherAnonCustodyRecord> {
    INSTANCE;

    @Override
    public ZetherAnonCustodyRecord read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonCustodyRecord.Deposit(FfiConverterTypeZetherAnonCustodyDeposit.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonCustodyRecord.KemVersion(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new ZetherAnonCustodyRecord.Request(FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonCustodyRecord value) {
        return switch (value) {
          case ZetherAnonCustodyRecord.Deposit(var deposit) ->
            (4L
            + FfiConverterTypeZetherAnonCustodyDeposit.INSTANCE.allocationSize(deposit));
          case ZetherAnonCustodyRecord.KemVersion(var version, var kemPk, var kemPkHash) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterString.INSTANCE.allocationSize(kemPk)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash));
          case ZetherAnonCustodyRecord.Request(var seq, var kemVersion, var kemPkHash, var k, var aK) ->
            (4L
            + FfiConverterInteger.INSTANCE.allocationSize(seq)
            + FfiConverterLong.INSTANCE.allocationSize(kemVersion)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash)
            + FfiConverterInteger.INSTANCE.allocationSize(k)
            + FfiConverterString.INSTANCE.allocationSize(aK));
        };
    }

    @Override
    public void write(ZetherAnonCustodyRecord value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonCustodyRecord.Deposit(var deposit) -> {
          buf.putInt(1);
          FfiConverterTypeZetherAnonCustodyDeposit.INSTANCE.write(deposit, buf);
        }
        case ZetherAnonCustodyRecord.KemVersion(var version, var kemPk, var kemPkHash) -> {
          buf.putInt(2);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterString.INSTANCE.write(kemPk, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
        }
        case ZetherAnonCustodyRecord.Request(var seq, var kemVersion, var kemPkHash, var k, var aK) -> {
          buf.putInt(3);
          FfiConverterInteger.INSTANCE.write(seq, buf);
          FfiConverterLong.INSTANCE.write(kemVersion, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
          FfiConverterInteger.INSTANCE.write(k, buf);
          FfiConverterString.INSTANCE.write(aK, buf);
        }
      };
    }
}





