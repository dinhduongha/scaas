package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditorOf implements FfiConverterRustBuffer<ZetherAuditorOf> {
    INSTANCE;

    @Override
    public ZetherAuditorOf read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAuditorOf.Sender();
        case 2 -> new ZetherAuditorOf.Recipient();
        case 3 -> new ZetherAuditorOf.Listed(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAuditorOf value) {
        return switch (value) {
          case ZetherAuditorOf.Sender() ->
            (4L);
          case ZetherAuditorOf.Recipient() ->
            (4L);
          case ZetherAuditorOf.Listed(var ua) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(ua));
        };
    }

    @Override
    public void write(ZetherAuditorOf value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAuditorOf.Sender() -> {
          buf.putInt(1);
        }
        case ZetherAuditorOf.Recipient() -> {
          buf.putInt(2);
        }
        case ZetherAuditorOf.Listed(var ua) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(ua, buf);
        }
      };
    }
}





