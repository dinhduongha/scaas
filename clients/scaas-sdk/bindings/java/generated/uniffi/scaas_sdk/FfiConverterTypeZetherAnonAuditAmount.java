package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditAmount implements FfiConverterRustBuffer<ZetherAnonAuditAmount> {
    INSTANCE;

    @Override
    public ZetherAnonAuditAmount read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonAuditAmount.Public(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonAuditAmount.Value(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new ZetherAnonAuditAmount.Absent();
        case 4 -> new ZetherAnonAuditAmount.Taxed(FfiConverterSequenceTypeZetherAnonAuditLeg.INSTANCE.read(buf)
          );
        case 5 -> new ZetherAnonAuditAmount.AboveBound();
        case 6 -> new ZetherAnonAuditAmount.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonAuditAmount value) {
        return switch (value) {
          case ZetherAnonAuditAmount.Public(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case ZetherAnonAuditAmount.Value(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case ZetherAnonAuditAmount.Absent() ->
            (4L);
          case ZetherAnonAuditAmount.Taxed(var legs) ->
            (4L
            + FfiConverterSequenceTypeZetherAnonAuditLeg.INSTANCE.allocationSize(legs));
          case ZetherAnonAuditAmount.AboveBound() ->
            (4L);
          case ZetherAnonAuditAmount.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAnonAuditAmount value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonAuditAmount.Public(var amount) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case ZetherAnonAuditAmount.Value(var amount) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case ZetherAnonAuditAmount.Absent() -> {
          buf.putInt(3);
        }
        case ZetherAnonAuditAmount.Taxed(var legs) -> {
          buf.putInt(4);
          FfiConverterSequenceTypeZetherAnonAuditLeg.INSTANCE.write(legs, buf);
        }
        case ZetherAnonAuditAmount.AboveBound() -> {
          buf.putInt(5);
        }
        case ZetherAnonAuditAmount.Refused() -> {
          buf.putInt(6);
        }
      };
    }
}





