package uniffi.scaas_sdk;


public enum FfiConverterTypePqzScopedKeyReview implements FfiConverterRustBuffer<PqzScopedKeyReview> {
  INSTANCE;

  @Override
  public PqzScopedKeyReview read(java.nio.ByteBuffer buf) {
    return new PqzScopedKeyReview(
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzScopedKeyReview value) {
      return (
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.fields())
      );
  }

  @Override
  public void write(PqzScopedKeyReview value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.fields(), buf);
  }
}



