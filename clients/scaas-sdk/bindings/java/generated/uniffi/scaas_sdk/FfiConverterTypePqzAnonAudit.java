package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAudit implements FfiConverterRustBuffer<PqzAnonAudit> {
  INSTANCE;

  @Override
  public PqzAnonAudit read(java.nio.ByteBuffer buf) {
    return new PqzAnonAudit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonAuditDeposit.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonAuditSpend.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAudit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceTypePqzAnonAuditDeposit.INSTANCE.allocationSize(value.deposits()) +
            FfiConverterSequenceTypePqzAnonAuditSpend.INSTANCE.allocationSize(value.spends()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.keyExposure())
      );
  }

  @Override
  public void write(PqzAnonAudit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceTypePqzAnonAuditDeposit.INSTANCE.write(value.deposits(), buf);
      FfiConverterSequenceTypePqzAnonAuditSpend.INSTANCE.write(value.spends(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.keyExposure(), buf);
  }
}



