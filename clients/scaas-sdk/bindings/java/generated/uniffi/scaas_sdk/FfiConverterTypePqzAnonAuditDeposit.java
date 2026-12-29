package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditDeposit implements FfiConverterRustBuffer<PqzAnonAuditDeposit> {
  INSTANCE;

  @Override
  public PqzAnonAuditDeposit read(java.nio.ByteBuffer buf) {
    return new PqzAnonAuditDeposit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAuditAmount.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAuditDeposit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.depositNo()) +
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.leafIndex()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.excluded()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.excludeRef()) +
            FfiConverterTypePqzAnonAuditAmount.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(PqzAnonAuditDeposit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.depositNo(), buf);
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.leafIndex(), buf);
      FfiConverterBoolean.INSTANCE.write(value.excluded(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.excludeRef(), buf);
      FfiConverterTypePqzAnonAuditAmount.INSTANCE.write(value.amount(), buf);
  }
}



