package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditPaid implements FfiConverterRustBuffer<PqzAuditPaid> {
    INSTANCE;

    @Override
    public PqzAuditPaid read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAuditPaid.Account(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new PqzAuditPaid.Pool();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAuditPaid value) {
        return switch (value) {
          case PqzAuditPaid.Account(var ua) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(ua));
          case PqzAuditPaid.Pool() ->
            (4L);
        };
    }

    @Override
    public void write(PqzAuditPaid value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAuditPaid.Account(var ua) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(ua, buf);
        }
        case PqzAuditPaid.Pool() -> {
          buf.putInt(2);
        }
      };
    }
}





