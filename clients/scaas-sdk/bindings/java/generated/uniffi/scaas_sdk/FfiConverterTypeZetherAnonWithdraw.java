package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonWithdraw implements FfiConverterRustBuffer<ZetherAnonWithdraw> {
  INSTANCE;

  @Override
  public ZetherAnonWithdraw read(java.nio.ByteBuffer buf) {
    return new ZetherAnonWithdraw(
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonLeg.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonRelayer.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayee.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonWithdraw value) {
      return (
            FfiConverterTypeZetherAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeZetherAnonNoteRef.INSTANCE.allocationSize(value.note()) +
            FfiConverterLong.INSTANCE.allocationSize(value.position()) +
            FfiConverterTypeZetherAnonLeg.INSTANCE.allocationSize(value.leg()) +
            FfiConverterString.INSTANCE.allocationSize(value.recipient()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterSequenceTypeZetherAnonRelayer.INSTANCE.allocationSize(value.relayers()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.allocationSize(value.ownLink()) +
            FfiConverterOptionalTypeAnonPayee.INSTANCE.allocationSize(value.payee()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.change()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherAnonWithdraw value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.write(value.note(), buf);
      FfiConverterLong.INSTANCE.write(value.position(), buf);
      FfiConverterTypeZetherAnonLeg.INSTANCE.write(value.leg(), buf);
      FfiConverterString.INSTANCE.write(value.recipient(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterSequenceTypeZetherAnonRelayer.INSTANCE.write(value.relayers(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.write(value.ownLink(), buf);
      FfiConverterOptionalTypeAnonPayee.INSTANCE.write(value.payee(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.change(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
  }
}



