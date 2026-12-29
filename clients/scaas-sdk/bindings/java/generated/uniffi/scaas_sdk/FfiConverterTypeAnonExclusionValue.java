package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonExclusionValue implements FfiConverterRustBuffer<AnonExclusionValue> {
    INSTANCE;

    @Override
    public AnonExclusionValue read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new AnonExclusionValue.Direct(FfiConverterSequenceTypeReviewField.INSTANCE.read(buf),
          FfiConverterTypeNativeQuote.INSTANCE.read(buf)
          );
        case 2 -> new AnonExclusionValue.Router(FfiConverterTypePrepared.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(AnonExclusionValue value) {
        return switch (value) {
          case AnonExclusionValue.Direct(var review, var quote) ->
            (4L
            + FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(review)
            + FfiConverterTypeNativeQuote.INSTANCE.allocationSize(quote));
          case AnonExclusionValue.Router(var v1) ->
            (4L
            + FfiConverterTypePrepared.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(AnonExclusionValue value, java.nio.ByteBuffer buf) {
      switch (value) {
        case AnonExclusionValue.Direct(var review, var quote) -> {
          buf.putInt(1);
          FfiConverterSequenceTypeReviewField.INSTANCE.write(review, buf);
          FfiConverterTypeNativeQuote.INSTANCE.write(quote, buf);
        }
        case AnonExclusionValue.Router(var v1) -> {
          buf.putInt(2);
          FfiConverterTypePrepared.INSTANCE.write(v1, buf);
        }
      };
    }
}





