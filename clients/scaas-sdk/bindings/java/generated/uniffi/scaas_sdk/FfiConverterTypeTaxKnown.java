package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxKnown implements FfiConverterRustBuffer<TaxKnown> {
    INSTANCE;

    @Override
    public TaxKnown read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new TaxKnown.Exact(FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new TaxKnown.Opened(FfiConverterLong.INSTANCE.read(buf)
          );
        case 3 -> new TaxKnown.Bound(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf)
          );
        case 4 -> new TaxKnown.Unknown();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(TaxKnown value) {
        return switch (value) {
          case TaxKnown.Exact(var tax) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(tax));
          case TaxKnown.Opened(var tax) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(tax));
          case TaxKnown.Bound(var least, var most) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(least)
            + FfiConverterLong.INSTANCE.allocationSize(most));
          case TaxKnown.Unknown() ->
            (4L);
        };
    }

    @Override
    public void write(TaxKnown value, java.nio.ByteBuffer buf) {
      switch (value) {
        case TaxKnown.Exact(var tax) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(tax, buf);
        }
        case TaxKnown.Opened(var tax) -> {
          buf.putInt(2);
          FfiConverterLong.INSTANCE.write(tax, buf);
        }
        case TaxKnown.Bound(var least, var most) -> {
          buf.putInt(3);
          FfiConverterLong.INSTANCE.write(least, buf);
          FfiConverterLong.INSTANCE.write(most, buf);
        }
        case TaxKnown.Unknown() -> {
          buf.putInt(4);
        }
      };
    }
}





