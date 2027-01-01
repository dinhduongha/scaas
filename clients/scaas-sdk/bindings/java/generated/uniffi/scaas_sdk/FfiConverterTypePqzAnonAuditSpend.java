package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditSpend implements FfiConverterRustBuffer<PqzAnonAuditSpend> {
  INSTANCE;

  @Override
  public PqzAnonAuditSpend read(java.nio.ByteBuffer buf) {
    return new PqzAnonAuditSpend(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAuditAmount.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAuditLink.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAuditSpend value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nullifierKey()) +
            FfiConverterByte.INSTANCE.allocationSize(value.kind()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.recipient()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterTypePqzAnonAuditAmount.INSTANCE.allocationSize(value.amount()) +
            FfiConverterTypePqzAnonAuditLink.INSTANCE.allocationSize(value.link()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.secondAuditor()) +
            FfiConverterOptionalBoolean.INSTANCE.allocationSize(value.secondReads()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payId())
      );
  }

  @Override
  public void write(PqzAnonAuditSpend value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nullifierKey(), buf);
      FfiConverterByte.INSTANCE.write(value.kind(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.recipient(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterTypePqzAnonAuditAmount.INSTANCE.write(value.amount(), buf);
      FfiConverterTypePqzAnonAuditLink.INSTANCE.write(value.link(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.secondAuditor(), buf);
      FfiConverterOptionalBoolean.INSTANCE.write(value.secondReads(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payId(), buf);
  }
}



