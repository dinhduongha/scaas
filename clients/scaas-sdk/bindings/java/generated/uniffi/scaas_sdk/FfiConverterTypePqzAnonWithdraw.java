package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonWithdraw implements FfiConverterRustBuffer<PqzAnonWithdraw> {
  INSTANCE;

  @Override
  public PqzAnonWithdraw read(java.nio.ByteBuffer buf) {
    return new PqzAnonWithdraw(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypePqzAnonNoteId.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterTypePqzAnonPayout.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCarrier.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonWithdraw value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypePqzAnonNoteId.INSTANCE.allocationSize(value.note()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.position()) +
            FfiConverterTypePqzAnonPayout.INSTANCE.allocationSize(value.payout()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterTypePqzAnonCarrier.INSTANCE.allocationSize(value.by()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.change()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(PqzAnonWithdraw value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypePqzAnonNoteId.INSTANCE.write(value.note(), buf);
      FfiConverterInteger.INSTANCE.write(value.position(), buf);
      FfiConverterTypePqzAnonPayout.INSTANCE.write(value.payout(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterTypePqzAnonCarrier.INSTANCE.write(value.by(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.change(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterOptionalTypePqzSecondAuditor.INSTANCE.write(value.secondAuditor(), buf);
  }
}



