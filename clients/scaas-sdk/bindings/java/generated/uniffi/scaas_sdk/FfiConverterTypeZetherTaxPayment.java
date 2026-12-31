package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxPayment implements FfiConverterRustBuffer<ZetherTaxPayment> {
  INSTANCE;

  @Override
  public ZetherTaxPayment read(java.nio.ByteBuffer buf) {
    return new ZetherTaxPayment(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxPay.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherHiddenFee.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxReference.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTaxPayment value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.account()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterString.INSTANCE.allocationSize(value.payment()) +
            FfiConverterTypeZetherTaxPay.INSTANCE.allocationSize(value.pay()) +
            FfiConverterOptionalTypeZetherHiddenFee.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.relayers()) +
            FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.allocationSize(value.auditorOf()) +
            FfiConverterByte.INSTANCE.allocationSize(value.auditorCheck()) +
            FfiConverterTypeZetherTaxReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.readWith()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.tableBits()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.boundBits()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherTaxPayment value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterInteger.INSTANCE.write(value.account(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.batch(), buf);
      FfiConverterString.INSTANCE.write(value.payment(), buf);
      FfiConverterTypeZetherTaxPay.INSTANCE.write(value.pay(), buf);
      FfiConverterOptionalTypeZetherHiddenFee.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.relayers(), buf);
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.write(value.auditor(), buf);
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.write(value.auditorOf(), buf);
      FfiConverterByte.INSTANCE.write(value.auditorCheck(), buf);
      FfiConverterTypeZetherTaxReference.INSTANCE.write(value.reference(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.readWith(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.tableBits(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.boundBits(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



