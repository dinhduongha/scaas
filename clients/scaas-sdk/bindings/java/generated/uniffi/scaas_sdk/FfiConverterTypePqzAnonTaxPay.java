package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTaxPay implements FfiConverterRustBuffer<PqzAnonTaxPay> {
  INSTANCE;

  @Override
  public PqzAnonTaxPay read(java.nio.ByteBuffer buf) {
    return new PqzAnonTaxPay(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypePqzAnonNoteId.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonTaxTerms.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCarrier.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonTaxPay value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypePqzAnonNoteId.INSTANCE.allocationSize(value.note()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.position()) +
            FfiConverterString.INSTANCE.allocationSize(value.payment()) +
            FfiConverterTypePqzAnonTaxTerms.INSTANCE.allocationSize(value.terms()) +
            FfiConverterTypePqzAnonCarrier.INSTANCE.allocationSize(value.by()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.change()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterLong.INSTANCE.allocationSize(value.afterBlocks()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.readWith()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.readAgreed()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.paidConfirmed()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.leastDeposits()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(PqzAnonTaxPay value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypePqzAnonNoteId.INSTANCE.write(value.note(), buf);
      FfiConverterInteger.INSTANCE.write(value.position(), buf);
      FfiConverterString.INSTANCE.write(value.payment(), buf);
      FfiConverterTypePqzAnonTaxTerms.INSTANCE.write(value.terms(), buf);
      FfiConverterTypePqzAnonCarrier.INSTANCE.write(value.by(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.change(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterLong.INSTANCE.write(value.afterBlocks(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.readWith(), buf);
      FfiConverterBoolean.INSTANCE.write(value.readAgreed(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.paidConfirmed(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.leastDeposits(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



