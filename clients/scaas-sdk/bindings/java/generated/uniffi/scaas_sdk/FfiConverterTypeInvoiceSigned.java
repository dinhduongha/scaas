package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceSigned implements FfiConverterRustBuffer<InvoiceSigned> {
  INSTANCE;

  @Override
  public InvoiceSigned read(java.nio.ByteBuffer buf) {
    return new InvoiceSigned(
      FfiConverterShort.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoiceSigned value) {
      return (
            FfiConverterShort.INSTANCE.allocationSize(value.kind()) +
            FfiConverterString.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.signature())
      );
  }

  @Override
  public void write(InvoiceSigned value, java.nio.ByteBuffer buf) {
      FfiConverterShort.INSTANCE.write(value.kind(), buf);
      FfiConverterString.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.signature(), buf);
  }
}



