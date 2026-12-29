package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditDeposit implements FfiConverterRustBuffer<ZetherAnonAuditDeposit> {
  INSTANCE;

  @Override
  public ZetherAnonAuditDeposit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAuditDeposit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAuditAmount.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAuditDeposit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.position()) +
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterLong.INSTANCE.allocationSize(value.leafIndex()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.excluded()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.excludeRef()) +
            FfiConverterTypeZetherAnonAuditAmount.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(ZetherAnonAuditDeposit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.position(), buf);
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterLong.INSTANCE.write(value.leafIndex(), buf);
      FfiConverterBoolean.INSTANCE.write(value.excluded(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.excludeRef(), buf);
      FfiConverterTypeZetherAnonAuditAmount.INSTANCE.write(value.amount(), buf);
  }
}



