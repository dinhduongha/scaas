package uniffi.scaas_sdk;


public enum FfiConverterTypeNotNow implements FfiConverterRustBuffer<NotNow> {
    INSTANCE;

    @Override
    public NotNow read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new NotNow.RelayLimit();
        case 2 -> new NotNow.NotYet(FfiConverterLong.INSTANCE.read(buf)
          );
        case 3 -> new NotNow.Deprecated();
        case 4 -> new NotNow.KindDisabled();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(NotNow value) {
        return switch (value) {
          case NotNow.RelayLimit() ->
            (4L);
          case NotNow.NotYet(var publicFrom) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(publicFrom));
          case NotNow.Deprecated() ->
            (4L);
          case NotNow.KindDisabled() ->
            (4L);
        };
    }

    @Override
    public void write(NotNow value, java.nio.ByteBuffer buf) {
      switch (value) {
        case NotNow.RelayLimit() -> {
          buf.putInt(1);
        }
        case NotNow.NotYet(var publicFrom) -> {
          buf.putInt(2);
          FfiConverterLong.INSTANCE.write(publicFrom, buf);
        }
        case NotNow.Deprecated() -> {
          buf.putInt(3);
        }
        case NotNow.KindDisabled() -> {
          buf.putInt(4);
        }
      };
    }
}





