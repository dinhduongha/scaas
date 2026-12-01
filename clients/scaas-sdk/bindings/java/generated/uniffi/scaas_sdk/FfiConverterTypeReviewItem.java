package uniffi.scaas_sdk;


public enum FfiConverterTypeReviewItem implements FfiConverterRustBuffer<ReviewItem> {
  INSTANCE;

  @Override
  public ReviewItem read(java.nio.ByteBuffer buf) {
    return new ReviewItem(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterTypeSetting.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ReviewItem value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.id()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.kept()) +
            FfiConverterTypeSetting.INSTANCE.allocationSize(value.setting())
      );
  }

  @Override
  public void write(ReviewItem value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.id(), buf);
      FfiConverterBoolean.INSTANCE.write(value.kept(), buf);
      FfiConverterTypeSetting.INSTANCE.write(value.setting(), buf);
  }
}



