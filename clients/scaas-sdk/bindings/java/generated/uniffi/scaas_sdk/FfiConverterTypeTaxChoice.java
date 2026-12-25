package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxChoice implements FfiConverterRustBuffer<TaxChoice> {
    INSTANCE;

    @Override
    public TaxChoice read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new TaxChoice.Class(FfiConverterByte.INSTANCE.read(buf)
          );
        case 2 -> new TaxChoice.Untaxed();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(TaxChoice value) {
        return switch (value) {
          case TaxChoice.Class(var id) ->
            (4L
            + FfiConverterByte.INSTANCE.allocationSize(id));
          case TaxChoice.Untaxed() ->
            (4L);
        };
    }

    @Override
    public void write(TaxChoice value, java.nio.ByteBuffer buf) {
      switch (value) {
        case TaxChoice.Class(var id) -> {
          buf.putInt(1);
          FfiConverterByte.INSTANCE.write(id, buf);
        }
        case TaxChoice.Untaxed() -> {
          buf.putInt(2);
        }
      };
    }
}





