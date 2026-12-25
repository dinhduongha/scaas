package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxSellerMatch implements FfiConverterRustBuffer<TaxSellerMatch> {
  INSTANCE;

  @Override
  public TaxSellerMatch read(java.nio.ByteBuffer buf) {
    return new TaxSellerMatch(
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypeTaxDifference.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalTypeTaxClassView.INSTANCE.read(buf),
      FfiConverterTypeTaxKnown.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxSellerMatch value) {
      return (
            FfiConverterBoolean.INSTANCE.allocationSize(value.paid()) +
            FfiConverterSequenceTypeTaxDifference.INSTANCE.allocationSize(value.differences()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.invoicePayId()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.net()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.invoiceNet()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterOptionalTypeTaxClassView.INSTANCE.allocationSize(value.terms()) +
            FfiConverterTypeTaxKnown.INSTANCE.allocationSize(value.tax()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.invoiceTax())
      );
  }

  @Override
  public void write(TaxSellerMatch value, java.nio.ByteBuffer buf) {
      FfiConverterBoolean.INSTANCE.write(value.paid(), buf);
      FfiConverterSequenceTypeTaxDifference.INSTANCE.write(value.differences(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.invoicePayId(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.net(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.invoiceNet(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterOptionalTypeTaxClassView.INSTANCE.write(value.terms(), buf);
      FfiConverterTypeTaxKnown.INSTANCE.write(value.tax(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.invoiceTax(), buf);
  }
}



