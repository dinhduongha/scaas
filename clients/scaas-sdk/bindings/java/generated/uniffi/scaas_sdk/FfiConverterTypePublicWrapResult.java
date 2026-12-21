package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWrapResult implements FfiConverterRustBuffer<PublicWrapResult> {
    INSTANCE;

    @Override
    public PublicWrapResult read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PublicWrapResult.Exists(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new PublicWrapResult.Created(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new PublicWrapResult.NotPossible(FfiConverterTypeNotPossible.INSTANCE.read(buf)
          );
        case 4 -> new PublicWrapResult.NotNow(FfiConverterTypeNotNow.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PublicWrapResult value) {
        return switch (value) {
          case PublicWrapResult.Exists(var address) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(address));
          case PublicWrapResult.Created(var address) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(address));
          case PublicWrapResult.NotPossible(var reason) ->
            (4L
            + FfiConverterTypeNotPossible.INSTANCE.allocationSize(reason));
          case PublicWrapResult.NotNow(var reason) ->
            (4L
            + FfiConverterTypeNotNow.INSTANCE.allocationSize(reason));
        };
    }

    @Override
    public void write(PublicWrapResult value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PublicWrapResult.Exists(var address) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(address, buf);
        }
        case PublicWrapResult.Created(var address) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(address, buf);
        }
        case PublicWrapResult.NotPossible(var reason) -> {
          buf.putInt(3);
          FfiConverterTypeNotPossible.INSTANCE.write(reason, buf);
        }
        case PublicWrapResult.NotNow(var reason) -> {
          buf.putInt(4);
          FfiConverterTypeNotNow.INSTANCE.write(reason, buf);
        }
      };
    }
}





