package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxInvoice implements FfiConverterRustBuffer<ZetherTaxInvoice> {
  INSTANCE;

  @Override
  public ZetherTaxInvoice read(java.nio.ByteBuffer buf) {
    return new ZetherTaxInvoice(
      FfiConverterTypeTaxInvoice.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxInvoice value) {
      return (
            FfiConverterTypeTaxInvoice.INSTANCE.allocationSize(value.invoice()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.key()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.signature())
      );
  }

  @Override
  public void write(ZetherTaxInvoice value, java.nio.ByteBuffer buf) {
      FfiConverterTypeTaxInvoice.INSTANCE.write(value.invoice(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.key(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.signature(), buf);
  }
}



