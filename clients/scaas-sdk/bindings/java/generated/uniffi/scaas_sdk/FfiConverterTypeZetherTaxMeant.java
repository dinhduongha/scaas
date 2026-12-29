package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxMeant implements FfiConverterRustBuffer<ZetherTaxMeant> {
  INSTANCE;

  @Override
  public ZetherTaxMeant read(java.nio.ByteBuffer buf) {
    return new ZetherTaxMeant(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeInvoiceReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxMeant value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.net()) +
            FfiConverterByte.INSTANCE.allocationSize(value._class()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.taxRatePpm()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.taxAmount()) +
            FfiConverterTypeInvoiceReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(ZetherTaxMeant value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.net(), buf);
      FfiConverterByte.INSTANCE.write(value._class(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.taxRatePpm(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.taxAmount(), buf);
      FfiConverterTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
  }
}



