package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditPaid implements FfiConverterRustBuffer<ZetherAuditPaid> {
    INSTANCE;

    @Override
    public ZetherAuditPaid read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAuditPaid.Account(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAuditPaid.Pool();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAuditPaid value) {
        return switch (value) {
          case ZetherAuditPaid.Account(var ua) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(ua));
          case ZetherAuditPaid.Pool() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAuditPaid value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAuditPaid.Account(var ua) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(ua, buf);
        }
        case ZetherAuditPaid.Pool() -> {
          buf.putInt(2);
        }
      };
    }
}





