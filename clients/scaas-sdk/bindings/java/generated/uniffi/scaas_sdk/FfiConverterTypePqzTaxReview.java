package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxReview implements FfiConverterRustBuffer<PqzTaxReview> {
  INSTANCE;

  @Override
  public PqzTaxReview read(java.nio.ByteBuffer buf) {
    return new PqzTaxReview(
      FfiConverterOptionalTypeTaxFit.INSTANCE.read(buf),
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxReview value) {
      return (
            FfiConverterOptionalTypeTaxFit.INSTANCE.allocationSize(value.fit()) +
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.warnings())
      );
  }

  @Override
  public void write(PqzTaxReview value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalTypeTaxFit.INSTANCE.write(value.fit(), buf);
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.warnings(), buf);
  }
}



