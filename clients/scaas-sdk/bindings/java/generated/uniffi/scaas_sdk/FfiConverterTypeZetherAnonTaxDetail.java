package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTaxDetail implements FfiConverterRustBuffer<ZetherAnonTaxDetail> {
  INSTANCE;

  @Override
  public ZetherAnonTaxDetail read(java.nio.ByteBuffer buf) {
    return new ZetherAnonTaxDetail(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonTaxReference.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonTaxReference.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonTaxDetail value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nf()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.net()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.tax()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterTypeZetherAnonTaxReference.INSTANCE.allocationSize(value.payeeReference()) +
            FfiConverterTypeZetherAnonTaxReference.INSTANCE.allocationSize(value.taxReference()) +
            FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherAnonTaxDetail value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nf(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.net(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.tax(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterTypeZetherAnonTaxReference.INSTANCE.write(value.payeeReference(), buf);
      FfiConverterTypeZetherAnonTaxReference.INSTANCE.write(value.taxReference(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.write(value.secondAuditor(), buf);
  }
}



