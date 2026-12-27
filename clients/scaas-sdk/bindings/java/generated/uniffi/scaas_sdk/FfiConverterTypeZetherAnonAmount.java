package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAmount implements FfiConverterRustBuffer<ZetherAnonAmount> {
    INSTANCE;

    @Override
    public ZetherAnonAmount read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonAmount.Value(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonAmount.Unknown();
        case 3 -> new ZetherAnonAmount.AboveBound();
        case 4 -> new ZetherAnonAmount.Unverified(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonAmount value) {
        return switch (value) {
          case ZetherAnonAmount.Value(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case ZetherAnonAmount.Unknown() ->
            (4L);
          case ZetherAnonAmount.AboveBound() ->
            (4L);
          case ZetherAnonAmount.Unverified(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
        };
    }

    @Override
    public void write(ZetherAnonAmount value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonAmount.Value(var amount) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case ZetherAnonAmount.Unknown() -> {
          buf.putInt(2);
        }
        case ZetherAnonAmount.AboveBound() -> {
          buf.putInt(3);
        }
        case ZetherAnonAmount.Unverified(var amount) -> {
          buf.putInt(4);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
      };
    }
}





