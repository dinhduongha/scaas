package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonPayout implements FfiConverterRustBuffer<PqzAnonPayout> {
    INSTANCE;

    @Override
    public PqzAnonPayout read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonPayout.Public(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonPayout.Hidden(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonPayout value) {
        return switch (value) {
          case PqzAnonPayout.Public(var recipient) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(recipient));
          case PqzAnonPayout.Hidden(var request) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(request));
        };
    }

    @Override
    public void write(PqzAnonPayout value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonPayout.Public(var recipient) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(recipient, buf);
        }
        case PqzAnonPayout.Hidden(var request) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(request, buf);
        }
      };
    }
}





