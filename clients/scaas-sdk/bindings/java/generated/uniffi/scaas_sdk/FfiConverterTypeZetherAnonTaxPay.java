package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTaxPay implements FfiConverterRustBuffer<ZetherAnonTaxPay> {
  INSTANCE;

  @Override
  public ZetherAnonTaxPay read(java.nio.ByteBuffer buf) {
    return new ZetherAnonTaxPay(
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxPay.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.read(buf),
      FfiConverterTypeZetherTaxReference.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonTaxPay value) {
      return (
            FfiConverterTypeZetherAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeZetherAnonNoteRef.INSTANCE.allocationSize(value.note()) +
            FfiConverterString.INSTANCE.allocationSize(value.payment()) +
            FfiConverterTypeZetherTaxPay.INSTANCE.allocationSize(value.pay()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.hiddenFee()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.gateway()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.allocationSize(value.ownLink()) +
            FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterTypeZetherTaxReference.INSTANCE.allocationSize(value.reference()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.readWith()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.leastDeposits()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherAnonTaxPay value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.write(value.note(), buf);
      FfiConverterString.INSTANCE.write(value.payment(), buf);
      FfiConverterTypeZetherTaxPay.INSTANCE.write(value.pay(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.hiddenFee(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.gateway(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.write(value.ownLink(), buf);
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.write(value.auditor(), buf);
      FfiConverterTypeZetherTaxReference.INSTANCE.write(value.reference(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.readWith(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.leastDeposits(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



