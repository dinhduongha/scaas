package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditLeg implements FfiConverterRustBuffer<ZetherAuditLeg> {
  INSTANCE;

  @Override
  public ZetherAuditLeg read(java.nio.ByteBuffer buf) {
    return new ZetherAuditLeg(
      FfiConverterTypeZetherAuditPaid.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAuditLeg value) {
      return (
            FfiConverterTypeZetherAuditPaid.INSTANCE.allocationSize(value.to()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(ZetherAuditLeg value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAuditPaid.INSTANCE.write(value.to(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
  }
}



