package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondReview implements FfiConverterRustBuffer<ZetherSecondReview> {
  INSTANCE;

  @Override
  public ZetherSecondReview read(java.nio.ByteBuffer buf) {
    return new ZetherSecondReview(
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondReview value) {
      return (
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.fields()) +
            FfiConverterString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(ZetherSecondReview value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.fields(), buf);
      FfiConverterString.INSTANCE.write(value.confirm(), buf);
  }
}



