package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditLink implements FfiConverterRustBuffer<ZetherAnonAuditLink> {
    INSTANCE;

    @Override
    public ZetherAnonAuditLink read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonAuditLink.Label(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonAuditLink.Unlisted();
        case 3 -> new ZetherAnonAuditLink.Absent();
        case 4 -> new ZetherAnonAuditLink.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonAuditLink value) {
        return switch (value) {
          case ZetherAnonAuditLink.Label(var label) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(label));
          case ZetherAnonAuditLink.Unlisted() ->
            (4L);
          case ZetherAnonAuditLink.Absent() ->
            (4L);
          case ZetherAnonAuditLink.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherAnonAuditLink value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonAuditLink.Label(var label) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(label, buf);
        }
        case ZetherAnonAuditLink.Unlisted() -> {
          buf.putInt(2);
        }
        case ZetherAnonAuditLink.Absent() -> {
          buf.putInt(3);
        }
        case ZetherAnonAuditLink.Refused() -> {
          buf.putInt(4);
        }
      };
    }
}





