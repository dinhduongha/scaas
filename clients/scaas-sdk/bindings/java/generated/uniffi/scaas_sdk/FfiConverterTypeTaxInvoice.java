package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxInvoice implements FfiConverterRustBuffer<TaxInvoice> {
  INSTANCE;

  @Override
  public TaxInvoice read(java.nio.ByteBuffer buf) {
    return new TaxInvoice(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterTypeInvoiceSignature.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(TaxInvoice value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.to()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payer()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.taxRatePpm()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.taxAmount()) +
            FfiConverterOptionalTypeInvoiceReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.validUntil()) +
            FfiConverterTypeInvoiceSignature.INSTANCE.allocationSize(value.signature())
      );
  }

  @Override
  public void write(TaxInvoice value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.to(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payer(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.taxRatePpm(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.taxAmount(), buf);
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.validUntil(), buf);
      FfiConverterTypeInvoiceSignature.INSTANCE.write(value.signature(), buf);
  }
}



