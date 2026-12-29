package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceReference implements FfiConverterRustBuffer<InvoiceReference> {
  INSTANCE;

  @Override
  public InvoiceReference read(java.nio.ByteBuffer buf) {
    return new InvoiceReference(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceReference value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.salt()) +
            FfiConverterString.INSTANCE.allocationSize(value.payNo())
      );
  }

  @Override
  public void write(InvoiceReference value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.salt(), buf);
      FfiConverterString.INSTANCE.write(value.payNo(), buf);
  }
}



