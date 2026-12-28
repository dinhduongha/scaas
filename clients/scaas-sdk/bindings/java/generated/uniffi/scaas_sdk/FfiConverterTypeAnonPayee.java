package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonPayee implements FfiConverterRustBuffer<AnonPayee> {
    INSTANCE;

    @Override
    public AnonPayee read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new AnonPayee.Request(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new AnonPayee.Published(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(AnonPayee value) {
        return switch (value) {
          case AnonPayee.Request(var request) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(request));
          case AnonPayee.Published(var ua) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(ua));
        };
    }

    @Override
    public void write(AnonPayee value, java.nio.ByteBuffer buf) {
      switch (value) {
        case AnonPayee.Request(var request) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(request, buf);
        }
        case AnonPayee.Published(var ua) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(ua, buf);
        }
      };
    }
}





