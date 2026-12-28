package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAudit implements FfiConverterRustBuffer<ZetherAnonAudit> {
  INSTANCE;

  @Override
  public ZetherAnonAudit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAudit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonAuditDeposit.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonAuditSpend.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAudit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceTypeZetherAnonAuditDeposit.INSTANCE.allocationSize(value.deposits()) +
            FfiConverterSequenceTypeZetherAnonAuditSpend.INSTANCE.allocationSize(value.spends())
      );
  }

  @Override
  public void write(ZetherAnonAudit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceTypeZetherAnonAuditDeposit.INSTANCE.write(value.deposits(), buf);
      FfiConverterSequenceTypeZetherAnonAuditSpend.INSTANCE.write(value.spends(), buf);
  }
}



