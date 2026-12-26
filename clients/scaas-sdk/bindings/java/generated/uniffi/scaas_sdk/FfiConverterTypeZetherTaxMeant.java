package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxMeant implements FfiConverterRustBuffer<ZetherTaxMeant> {
  INSTANCE;

  @Override
  public ZetherTaxMeant read(java.nio.ByteBuffer buf) {
    return new ZetherTaxMeant(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterTypeInvoiceReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxMeant value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.net()) +
            FfiConverterByte.INSTANCE.allocationSize(value._class()) +
            FfiConverterTypeInvoiceReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(ZetherTaxMeant value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.net(), buf);
      FfiConverterByte.INSTANCE.write(value._class(), buf);
      FfiConverterTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
  }
}



