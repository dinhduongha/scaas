package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditLine implements FfiConverterRustBuffer<ZetherAuditLine> {
    INSTANCE;

    @Override
    public ZetherAuditLine read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAuditLine.Shared(FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAuditLine.Listed();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAuditLine value) {
        return switch (value) {
          case ZetherAuditLine.Shared(var epoch) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(epoch));
          case ZetherAuditLine.Listed() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAuditLine value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAuditLine.Shared(var epoch) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(epoch, buf);
        }
        case ZetherAuditLine.Listed() -> {
          buf.putInt(2);
        }
      };
    }
}





