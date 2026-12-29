package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTaxNext implements FfiConverterRustBuffer<PqzAnonTaxNext> {
    INSTANCE;

    @Override
    public PqzAnonTaxNext read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonTaxNext.Owed(FfiConverterTypePqzAnonOwed.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonTaxNext.Confirm(FfiConverterTypePqzAnonTaxReview.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonTaxNext value) {
        return switch (value) {
          case PqzAnonTaxNext.Owed(var v1) ->
            (4L
            + FfiConverterTypePqzAnonOwed.INSTANCE.allocationSize(v1));
          case PqzAnonTaxNext.Confirm(var v1) ->
            (4L
            + FfiConverterTypePqzAnonTaxReview.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(PqzAnonTaxNext value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonTaxNext.Owed(var v1) -> {
          buf.putInt(1);
          FfiConverterTypePqzAnonOwed.INSTANCE.write(v1, buf);
        }
        case PqzAnonTaxNext.Confirm(var v1) -> {
          buf.putInt(2);
          FfiConverterTypePqzAnonTaxReview.INSTANCE.write(v1, buf);
        }
      };
    }
}





