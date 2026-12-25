package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceChoice implements FfiConverterRustBuffer<InvoiceChoice> {
  INSTANCE;

  @Override
  public InvoiceChoice read(java.nio.ByteBuffer buf) {
    return new InvoiceChoice(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeTaxChoice.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceChoice value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.price()) +
            FfiConverterOptionalTypeTaxChoice.INSTANCE.allocationSize(value.pay()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.unsignedConfirmed())
      );
  }

  @Override
  public void write(InvoiceChoice value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.price(), buf);
      FfiConverterOptionalTypeTaxChoice.INSTANCE.write(value.pay(), buf);
      FfiConverterBoolean.INSTANCE.write(value.unsignedConfirmed(), buf);
  }
}



