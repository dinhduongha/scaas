package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAmount implements FfiConverterRustBuffer<PqzAnonAmount> {
    INSTANCE;

    @Override
    public PqzAnonAmount read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonAmount.Value(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonAmount.Unknown();
        case 3 -> new PqzAnonAmount.Unverified(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonAmount value) {
        return switch (value) {
          case PqzAnonAmount.Value(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case PqzAnonAmount.Unknown() ->
            (4L);
          case PqzAnonAmount.Unverified(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
        };
    }

    @Override
    public void write(PqzAnonAmount value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonAmount.Value(var amount) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case PqzAnonAmount.Unknown() -> {
          buf.putInt(2);
        }
        case PqzAnonAmount.Unverified(var amount) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
      };
    }
}





