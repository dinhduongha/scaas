package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxInvoiceRequest implements FfiConverterRustBuffer<PqzTaxInvoiceRequest> {
  INSTANCE;

  @Override
  public PqzTaxInvoiceRequest read(java.nio.ByteBuffer buf) {
    return new PqzTaxInvoiceRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxInvoiceRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.taxRatePpm()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.taxAmount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payNo()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payer()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.validUntil()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.sign())
      );
  }

  @Override
  public void write(PqzTaxInvoiceRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.taxRatePpm(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.taxAmount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payNo(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payer(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.validUntil(), buf);
      FfiConverterBoolean.INSTANCE.write(value.sign(), buf);
  }
}



