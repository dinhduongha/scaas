package uniffi.scaas_sdk;


public enum FfiConverterTypeNotPossible implements FfiConverterRustBuffer<NotPossible> {
    INSTANCE;

    @Override
    public NotPossible read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new NotPossible.Decimals();
        case 2 -> new NotPossible.NoRelease();
        case 3 -> new NotPossible.NoHook();
        case 4 -> new NotPossible.NoPrecompile();
        case 5 -> new NotPossible.NoPool();
        case 6 -> new NotPossible.NoKeyKind();
        case 7 -> new NotPossible.NotPqzl();
        case 8 -> new NotPossible.UnderlyingRefused(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(NotPossible value) {
        return switch (value) {
          case NotPossible.Decimals() ->
            (4L);
          case NotPossible.NoRelease() ->
            (4L);
          case NotPossible.NoHook() ->
            (4L);
          case NotPossible.NoPrecompile() ->
            (4L);
          case NotPossible.NoPool() ->
            (4L);
          case NotPossible.NoKeyKind() ->
            (4L);
          case NotPossible.NotPqzl() ->
            (4L);
          case NotPossible.UnderlyingRefused(var error) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(error));
        };
    }

    @Override
    public void write(NotPossible value, java.nio.ByteBuffer buf) {
      switch (value) {
        case NotPossible.Decimals() -> {
          buf.putInt(1);
        }
        case NotPossible.NoRelease() -> {
          buf.putInt(2);
        }
        case NotPossible.NoHook() -> {
          buf.putInt(3);
        }
        case NotPossible.NoPrecompile() -> {
          buf.putInt(4);
        }
        case NotPossible.NoPool() -> {
          buf.putInt(5);
        }
        case NotPossible.NoKeyKind() -> {
          buf.putInt(6);
        }
        case NotPossible.NotPqzl() -> {
          buf.putInt(7);
        }
        case NotPossible.UnderlyingRefused(var error) -> {
          buf.putInt(8);
          FfiConverterString.INSTANCE.write(error, buf);
        }
      };
    }
}





