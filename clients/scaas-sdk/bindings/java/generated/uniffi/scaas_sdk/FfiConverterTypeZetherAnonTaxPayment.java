package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTaxPayment implements FfiConverterRustBuffer<ZetherAnonTaxPayment> {
  INSTANCE;

  @Override
  public ZetherAnonTaxPayment read(java.nio.ByteBuffer buf) {
    return new ZetherAnonTaxPayment(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonTaxDetail.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonTaxPayment value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.root()) +
            FfiConverterString.INSTANCE.allocationSize(value.nf()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.total()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterOptionalTypeZetherAnonTaxDetail.INSTANCE.allocationSize(value.detail())
      );
  }

  @Override
  public void write(ZetherAnonTaxPayment value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.root(), buf);
      FfiConverterString.INSTANCE.write(value.nf(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.total(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterOptionalTypeZetherAnonTaxDetail.INSTANCE.write(value.detail(), buf);
  }
}



