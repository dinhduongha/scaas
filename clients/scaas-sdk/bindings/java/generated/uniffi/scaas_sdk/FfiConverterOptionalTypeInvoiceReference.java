package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeInvoiceReference implements FfiConverterRustBuffer<InvoiceReference> {
  INSTANCE;

  @Override
  public InvoiceReference read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeInvoiceReference.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(InvoiceReference value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeInvoiceReference.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(InvoiceReference value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeInvoiceReference.INSTANCE.write(value, buf);
    }
  }
}



