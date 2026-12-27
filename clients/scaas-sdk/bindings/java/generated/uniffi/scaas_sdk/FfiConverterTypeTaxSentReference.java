package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxSentReference implements FfiConverterRustBuffer<TaxSentReference> {
    INSTANCE;

    @Override
    public TaxSentReference read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new TaxSentReference.NoEnvelope();
        case 2 -> new TaxSentReference.Unavailable();
        case 3 -> new TaxSentReference.Opened(FfiConverterTypeInvoiceReference.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(TaxSentReference value) {
        return switch (value) {
          case TaxSentReference.NoEnvelope() ->
            (4L);
          case TaxSentReference.Unavailable() ->
            (4L);
          case TaxSentReference.Opened(var reference) ->
            (4L
            + FfiConverterTypeInvoiceReference.INSTANCE.allocationSize(reference));
        };
    }

    @Override
    public void write(TaxSentReference value, java.nio.ByteBuffer buf) {
      switch (value) {
        case TaxSentReference.NoEnvelope() -> {
          buf.putInt(1);
        }
        case TaxSentReference.Unavailable() -> {
          buf.putInt(2);
        }
        case TaxSentReference.Opened(var reference) -> {
          buf.putInt(3);
          FfiConverterTypeInvoiceReference.INSTANCE.write(reference, buf);
        }
      };
    }
}





