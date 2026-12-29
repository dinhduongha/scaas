package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxReference implements FfiConverterRustBuffer<ZetherTaxReference> {
  INSTANCE;

  @Override
  public ZetherTaxReference read(java.nio.ByteBuffer buf) {
    return new ZetherTaxReference(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxSeal.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxReference value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payNo()) +
            FfiConverterTypeZetherTaxSeal.INSTANCE.allocationSize(value.seal()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.without())
      );
  }

  @Override
  public void write(ZetherTaxReference value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.payNo(), buf);
      FfiConverterTypeZetherTaxSeal.INSTANCE.write(value.seal(), buf);
      FfiConverterBoolean.INSTANCE.write(value.without(), buf);
  }
}



