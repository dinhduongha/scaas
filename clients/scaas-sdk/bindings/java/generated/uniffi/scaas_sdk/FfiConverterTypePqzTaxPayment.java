package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxPayment implements FfiConverterRustBuffer<PqzTaxPayment> {
  INSTANCE;

  @Override
  public PqzTaxPayment read(java.nio.ByteBuffer buf) {
    return new PqzTaxPayment(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzTaxPay.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzHiddenFee.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterTypePqzTaxReference.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxPayment value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterString.INSTANCE.allocationSize(value.payment()) +
            FfiConverterTypePqzTaxPay.INSTANCE.allocationSize(value.pay()) +
            FfiConverterOptionalTypePqzHiddenFee.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.audited()) +
            FfiConverterTypePqzTaxReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.readWith()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.readAgreed()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.paidConfirmed()) +
            FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.allocationSize(value.acceptTokenKeyExposure()) +
            FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(PqzTaxPayment value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.batch(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterString.INSTANCE.write(value.payment(), buf);
      FfiConverterTypePqzTaxPay.INSTANCE.write(value.pay(), buf);
      FfiConverterOptionalTypePqzHiddenFee.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterBoolean.INSTANCE.write(value.audited(), buf);
      FfiConverterTypePqzTaxReference.INSTANCE.write(value.reference(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.readWith(), buf);
      FfiConverterBoolean.INSTANCE.write(value.readAgreed(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.paidConfirmed(), buf);
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
      FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.write(value.secondAuditor(), buf);
  }
}



