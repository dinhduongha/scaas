package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxReview implements FfiConverterRustBuffer<ZetherTaxReview> {
  INSTANCE;

  @Override
  public ZetherTaxReview read(java.nio.ByteBuffer buf) {
    return new ZetherTaxReview(
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherTaxChange.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxReview value) {
      return (
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.fields()) +
            FfiConverterSequenceTypeZetherTaxChange.INSTANCE.allocationSize(value.changes()) +
            FfiConverterString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(ZetherTaxReview value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.fields(), buf);
      FfiConverterSequenceTypeZetherTaxChange.INSTANCE.write(value.changes(), buf);
      FfiConverterString.INSTANCE.write(value.confirm(), buf);
  }
}



