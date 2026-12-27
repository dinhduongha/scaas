package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonVersionUse implements FfiConverterRustBuffer<ZetherAnonVersionUse> {
    INSTANCE;

    @Override
    public ZetherAnonVersionUse read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonVersionUse.Dedicated(FfiConverterString.INSTANCE.read(buf),
          FfiConverterOptionalLong.INSTANCE.read(buf),
          FfiConverterInt64Array.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonVersionUse.DedicatedElsewhere();
        case 3 -> new ZetherAnonVersionUse.Shared();
        case 4 -> new ZetherAnonVersionUse.Unconfirmed();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonVersionUse value) {
        return switch (value) {
          case ZetherAnonVersionUse.Dedicated(var token, var point, var earlier) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(token)
            + FfiConverterOptionalLong.INSTANCE.allocationSize(point)
            + FfiConverterInt64Array.INSTANCE.allocationSize(earlier));
          case ZetherAnonVersionUse.DedicatedElsewhere() ->
            (4L);
          case ZetherAnonVersionUse.Shared() ->
            (4L);
          case ZetherAnonVersionUse.Unconfirmed() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAnonVersionUse value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonVersionUse.Dedicated(var token, var point, var earlier) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(token, buf);
          FfiConverterOptionalLong.INSTANCE.write(point, buf);
          FfiConverterInt64Array.INSTANCE.write(earlier, buf);
        }
        case ZetherAnonVersionUse.DedicatedElsewhere() -> {
          buf.putInt(2);
        }
        case ZetherAnonVersionUse.Shared() -> {
          buf.putInt(3);
        }
        case ZetherAnonVersionUse.Unconfirmed() -> {
          buf.putInt(4);
        }
      };
    }
}





