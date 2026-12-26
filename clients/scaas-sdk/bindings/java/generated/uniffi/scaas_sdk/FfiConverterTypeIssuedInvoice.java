package uniffi.scaas_sdk;


public enum FfiConverterTypeIssuedInvoice implements FfiConverterRustBuffer<IssuedInvoice> {
  INSTANCE;

  @Override
  public IssuedInvoice read(java.nio.ByteBuffer buf) {
    return new IssuedInvoice(
      FfiConverterTypeTaxInvoice.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceSigned.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(IssuedInvoice value) {
      return (
            FfiConverterTypeTaxInvoice.INSTANCE.allocationSize(value.invoice()) +
            FfiConverterOptionalTypeInvoiceSigned.INSTANCE.allocationSize(value.signed())
      );
  }

  @Override
  public void write(IssuedInvoice value, java.nio.ByteBuffer buf) {
      FfiConverterTypeTaxInvoice.INSTANCE.write(value.invoice(), buf);
      FfiConverterOptionalTypeInvoiceSigned.INSTANCE.write(value.signed(), buf);
  }
}



