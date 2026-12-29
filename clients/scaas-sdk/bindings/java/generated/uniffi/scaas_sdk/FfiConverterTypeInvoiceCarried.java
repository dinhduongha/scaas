package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceCarried implements FfiConverterRustBuffer<InvoiceCarried> {
  INSTANCE;

  @Override
  public InvoiceCarried read(java.nio.ByteBuffer buf) {
    return new InvoiceCarried(
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceCarried value) {
      return (
            FfiConverterSequenceString.INSTANCE.allocationSize(value.parts()) +
            FfiConverterString.INSTANCE.allocationSize(value.text()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.readable())
      );
  }

  @Override
  public void write(InvoiceCarried value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceString.INSTANCE.write(value.parts(), buf);
      FfiConverterString.INSTANCE.write(value.text(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.readable(), buf);
  }
}



