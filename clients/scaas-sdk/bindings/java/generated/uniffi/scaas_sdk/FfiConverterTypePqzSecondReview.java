package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondReview implements FfiConverterRustBuffer<PqzSecondReview> {
  INSTANCE;

  @Override
  public PqzSecondReview read(java.nio.ByteBuffer buf) {
    return new PqzSecondReview(
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondReview value) {
      return (
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.fields()) +
            FfiConverterString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(PqzSecondReview value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.fields(), buf);
      FfiConverterString.INSTANCE.write(value.confirm(), buf);
  }
}



