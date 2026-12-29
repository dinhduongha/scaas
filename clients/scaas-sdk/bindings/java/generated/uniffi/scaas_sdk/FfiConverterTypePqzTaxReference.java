package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxReference implements FfiConverterRustBuffer<PqzTaxReference> {
  INSTANCE;

  @Override
  public PqzTaxReference read(java.nio.ByteBuffer buf) {
    return new PqzTaxReference(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypePqzTaxSeal.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxReference value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payNo()) +
            FfiConverterTypePqzTaxSeal.INSTANCE.allocationSize(value.seal()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.without())
      );
  }

  @Override
  public void write(PqzTaxReference value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.payNo(), buf);
      FfiConverterTypePqzTaxSeal.INSTANCE.write(value.seal(), buf);
      FfiConverterBoolean.INSTANCE.write(value.without(), buf);
  }
}



