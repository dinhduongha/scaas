package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustodyRecord implements FfiConverterRustBuffer<PqzAnonCustodyRecord> {
    INSTANCE;

    @Override
    public PqzAnonCustodyRecord read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonCustodyRecord.DepositPublic(FfiConverterTypePqzAnonDepositPublic.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonCustodyRecord.DepositHidden(FfiConverterTypePqzAnonDepositHidden.INSTANCE.read(buf)
          );
        case 3 -> new PqzAnonCustodyRecord.KemVersion(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        case 4 -> new PqzAnonCustodyRecord.Request(FfiConverterInteger.INSTANCE.read(buf),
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
    public long allocationSize(PqzAnonCustodyRecord value) {
        return switch (value) {
          case PqzAnonCustodyRecord.DepositPublic(var deposit) ->
            (4L
            + FfiConverterTypePqzAnonDepositPublic.INSTANCE.allocationSize(deposit));
          case PqzAnonCustodyRecord.DepositHidden(var deposit) ->
            (4L
            + FfiConverterTypePqzAnonDepositHidden.INSTANCE.allocationSize(deposit));
          case PqzAnonCustodyRecord.KemVersion(var version, var kemPk, var kemPkHash) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterString.INSTANCE.allocationSize(kemPk)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash));
          case PqzAnonCustodyRecord.Request(var seq, var kemVersion, var kemPkHash, var k, var aK) ->
            (4L
            + FfiConverterInteger.INSTANCE.allocationSize(seq)
            + FfiConverterLong.INSTANCE.allocationSize(kemVersion)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash)
            + FfiConverterInteger.INSTANCE.allocationSize(k)
            + FfiConverterString.INSTANCE.allocationSize(aK));
        };
    }

    @Override
    public void write(PqzAnonCustodyRecord value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonCustodyRecord.DepositPublic(var deposit) -> {
          buf.putInt(1);
          FfiConverterTypePqzAnonDepositPublic.INSTANCE.write(deposit, buf);
        }
        case PqzAnonCustodyRecord.DepositHidden(var deposit) -> {
          buf.putInt(2);
          FfiConverterTypePqzAnonDepositHidden.INSTANCE.write(deposit, buf);
        }
        case PqzAnonCustodyRecord.KemVersion(var version, var kemPk, var kemPkHash) -> {
          buf.putInt(3);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterString.INSTANCE.write(kemPk, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
        }
        case PqzAnonCustodyRecord.Request(var seq, var kemVersion, var kemPkHash, var k, var aK) -> {
          buf.putInt(4);
          FfiConverterInteger.INSTANCE.write(seq, buf);
          FfiConverterLong.INSTANCE.write(kemVersion, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
          FfiConverterInteger.INSTANCE.write(k, buf);
          FfiConverterString.INSTANCE.write(aK, buf);
        }
      };
    }
}





