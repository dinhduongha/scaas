package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonOwedBy implements FfiConverterRustBuffer<PqzAnonOwedBy> {
    INSTANCE;

    @Override
    public PqzAnonOwedBy read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonOwedBy.Relayer();
        case 2 -> new PqzAnonOwedBy.Anyone(FfiConverterBoolean.INSTANCE.read(buf),
          FfiConverterOptionalString.INSTANCE.read(buf)
          );
        case 3 -> new PqzAnonOwedBy.Own(FfiConverterString.INSTANCE.read(buf),
          FfiConverterBoolean.INSTANCE.read(buf),
          FfiConverterOptionalString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonOwedBy value) {
        return switch (value) {
          case PqzAnonOwedBy.Relayer() ->
            (4L);
          case PqzAnonOwedBy.Anyone(var linked, var feeRecipient) ->
            (4L
            + FfiConverterBoolean.INSTANCE.allocationSize(linked)
            + FfiConverterOptionalString.INSTANCE.allocationSize(feeRecipient));
          case PqzAnonOwedBy.Own(var account, var linked, var feeRecipient) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(account)
            + FfiConverterBoolean.INSTANCE.allocationSize(linked)
            + FfiConverterOptionalString.INSTANCE.allocationSize(feeRecipient));
        };
    }

    @Override
    public void write(PqzAnonOwedBy value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonOwedBy.Relayer() -> {
          buf.putInt(1);
        }
        case PqzAnonOwedBy.Anyone(var linked, var feeRecipient) -> {
          buf.putInt(2);
          FfiConverterBoolean.INSTANCE.write(linked, buf);
          FfiConverterOptionalString.INSTANCE.write(feeRecipient, buf);
        }
        case PqzAnonOwedBy.Own(var account, var linked, var feeRecipient) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(account, buf);
          FfiConverterBoolean.INSTANCE.write(linked, buf);
          FfiConverterOptionalString.INSTANCE.write(feeRecipient, buf);
        }
      };
    }
}





