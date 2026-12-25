package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoicePayment implements FfiConverterRustBuffer<InvoicePayment> {
  INSTANCE;

  @Override
  public InvoicePayment read(java.nio.ByteBuffer buf) {
    return new InvoicePayment(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalByte.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(InvoicePayment value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterLong.INSTANCE.allocationSize(value.net()) +
            FfiConverterOptionalByte.INSTANCE.allocationSize(value._class()) +
            FfiConverterLong.INSTANCE.allocationSize(value.tax()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.signed())
      );
  }

  @Override
  public void write(InvoicePayment value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterLong.INSTANCE.write(value.net(), buf);
      FfiConverterOptionalByte.INSTANCE.write(value._class(), buf);
      FfiConverterLong.INSTANCE.write(value.tax(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payId(), buf);
      FfiConverterBoolean.INSTANCE.write(value.signed(), buf);
  }
}



