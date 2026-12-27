package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTaxReference implements FfiConverterRustBuffer<ZetherAnonTaxReference> {
    INSTANCE;

    @Override
    public ZetherAnonTaxReference read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonTaxReference.NoEnvelope();
        case 2 -> new ZetherAnonTaxReference.Unavailable();
        case 3 -> new ZetherAnonTaxReference.Opened(FfiConverterTypeInvoiceReference.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonTaxReference value) {
        return switch (value) {
          case ZetherAnonTaxReference.NoEnvelope() ->
            (4L);
          case ZetherAnonTaxReference.Unavailable() ->
            (4L);
          case ZetherAnonTaxReference.Opened(var reference) ->
            (4L
            + FfiConverterTypeInvoiceReference.INSTANCE.allocationSize(reference));
        };
    }

    @Override
    public void write(ZetherAnonTaxReference value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonTaxReference.NoEnvelope() -> {
          buf.putInt(1);
        }
        case ZetherAnonTaxReference.Unavailable() -> {
          buf.putInt(2);
        }
        case ZetherAnonTaxReference.Opened(var reference) -> {
          buf.putInt(3);
          FfiConverterTypeInvoiceReference.INSTANCE.write(reference, buf);
        }
      };
    }
}





