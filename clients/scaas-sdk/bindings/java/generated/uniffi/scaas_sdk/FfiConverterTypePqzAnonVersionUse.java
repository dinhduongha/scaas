package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonVersionUse implements FfiConverterRustBuffer<PqzAnonVersionUse> {
    INSTANCE;

    @Override
    public PqzAnonVersionUse read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonVersionUse.Dedicated(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterOptionalLong.INSTANCE.read(buf),
          FfiConverterInt64Array.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonVersionUse.Shared();
        case 3 -> new PqzAnonVersionUse.Unconfirmed();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonVersionUse value) {
        return switch (value) {
          case PqzAnonVersionUse.Dedicated(var chainUid, var token, var point, var earlier) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(chainUid)
            + FfiConverterString.INSTANCE.allocationSize(token)
            + FfiConverterOptionalLong.INSTANCE.allocationSize(point)
            + FfiConverterInt64Array.INSTANCE.allocationSize(earlier));
          case PqzAnonVersionUse.Shared() ->
            (4L);
          case PqzAnonVersionUse.Unconfirmed() ->
            (4L);
        };
    }

    @Override
    public void write(PqzAnonVersionUse value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonVersionUse.Dedicated(var chainUid, var token, var point, var earlier) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(chainUid, buf);
          FfiConverterString.INSTANCE.write(token, buf);
          FfiConverterOptionalLong.INSTANCE.write(point, buf);
          FfiConverterInt64Array.INSTANCE.write(earlier, buf);
        }
        case PqzAnonVersionUse.Shared() -> {
          buf.putInt(2);
        }
        case PqzAnonVersionUse.Unconfirmed() -> {
          buf.putInt(3);
        }
      };
    }
}





