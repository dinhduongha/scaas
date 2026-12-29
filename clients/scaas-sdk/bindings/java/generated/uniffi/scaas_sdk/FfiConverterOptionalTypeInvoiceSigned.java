package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeInvoiceSigned implements FfiConverterRustBuffer<InvoiceSigned> {
  INSTANCE;

  @Override
  public InvoiceSigned read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeInvoiceSigned.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(InvoiceSigned value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeInvoiceSigned.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(InvoiceSigned value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeInvoiceSigned.INSTANCE.write(value, buf);
    }
  }
}



