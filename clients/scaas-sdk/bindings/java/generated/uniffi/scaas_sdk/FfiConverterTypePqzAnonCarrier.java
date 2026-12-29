package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCarrier implements FfiConverterRustBuffer<PqzAnonCarrier> {
    INSTANCE;

    @Override
    public PqzAnonCarrier read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonCarrier.Relayer(FfiConverterTypePqzAnonRelayer.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonCarrier.Own(FfiConverterString.INSTANCE.read(buf),
          FfiConverterBoolean.INSTANCE.read(buf),
          FfiConverterOptionalString.INSTANCE.read(buf),
          FfiConverterOptionalString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonCarrier value) {
        return switch (value) {
          case PqzAnonCarrier.Relayer(var relayer) ->
            (4L
            + FfiConverterTypePqzAnonRelayer.INSTANCE.allocationSize(relayer));
          case PqzAnonCarrier.Own(var account, var linked, var feeB, var feeL) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(account)
            + FfiConverterBoolean.INSTANCE.allocationSize(linked)
            + FfiConverterOptionalString.INSTANCE.allocationSize(feeB)
            + FfiConverterOptionalString.INSTANCE.allocationSize(feeL));
        };
    }

    @Override
    public void write(PqzAnonCarrier value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonCarrier.Relayer(var relayer) -> {
          buf.putInt(1);
          FfiConverterTypePqzAnonRelayer.INSTANCE.write(relayer, buf);
        }
        case PqzAnonCarrier.Own(var account, var linked, var feeB, var feeL) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(account, buf);
          FfiConverterBoolean.INSTANCE.write(linked, buf);
          FfiConverterOptionalString.INSTANCE.write(feeB, buf);
          FfiConverterOptionalString.INSTANCE.write(feeL, buf);
        }
      };
    }
}





