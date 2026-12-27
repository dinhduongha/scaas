package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditLegValue implements FfiConverterRustBuffer<ZetherAnonAuditLegValue> {
  INSTANCE;

  @Override
  public ZetherAnonAuditLegValue read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAuditLegValue(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAuditLegAmount.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAuditLegValue value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.to()) +
            FfiConverterTypeZetherAnonAuditLegAmount.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(ZetherAnonAuditLegValue value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.to(), buf);
      FfiConverterTypeZetherAnonAuditLegAmount.INSTANCE.write(value.amount(), buf);
  }
}



