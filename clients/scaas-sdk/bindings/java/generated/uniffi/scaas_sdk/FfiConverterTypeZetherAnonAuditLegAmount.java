package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditLegAmount implements FfiConverterRustBuffer<ZetherAnonAuditLegAmount> {
    INSTANCE;

    @Override
    public ZetherAnonAuditLegAmount read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonAuditLegAmount.Public(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonAuditLegAmount.Value(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new ZetherAnonAuditLegAmount.Absent();
        case 4 -> new ZetherAnonAuditLegAmount.AboveBound();
        case 5 -> new ZetherAnonAuditLegAmount.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonAuditLegAmount value) {
        return switch (value) {
          case ZetherAnonAuditLegAmount.Public(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case ZetherAnonAuditLegAmount.Value(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case ZetherAnonAuditLegAmount.Absent() ->
            (4L);
          case ZetherAnonAuditLegAmount.AboveBound() ->
            (4L);
          case ZetherAnonAuditLegAmount.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAnonAuditLegAmount value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonAuditLegAmount.Public(var amount) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case ZetherAnonAuditLegAmount.Value(var amount) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case ZetherAnonAuditLegAmount.Absent() -> {
          buf.putInt(3);
        }
        case ZetherAnonAuditLegAmount.AboveBound() -> {
          buf.putInt(4);
        }
        case ZetherAnonAuditLegAmount.Refused() -> {
          buf.putInt(5);
        }
      };
    }
}





