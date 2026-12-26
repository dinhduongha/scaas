package uniffi.scaas_sdk;


public enum FfiConverterTypeCheckedInvoice implements FfiConverterRustBuffer<CheckedInvoice> {
  INSTANCE;

  @Override
  public CheckedInvoice read(java.nio.ByteBuffer buf) {
    return new CheckedInvoice(
      FfiConverterTypeTaxInvoice.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(CheckedInvoice value) {
      return (
            FfiConverterTypeTaxInvoice.INSTANCE.allocationSize(value.invoice()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.signed())
      );
  }

  @Override
  public void write(CheckedInvoice value, java.nio.ByteBuffer buf) {
      FfiConverterTypeTaxInvoice.INSTANCE.write(value.invoice(), buf);
      FfiConverterBoolean.INSTANCE.write(value.signed(), buf);
  }
}



