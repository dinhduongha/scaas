package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditor implements FfiConverterRustBuffer<ZetherSecondAuditor> {
  INSTANCE;

  @Override
  public ZetherSecondAuditor read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditor(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditor value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(ZetherSecondAuditor value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payId(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.confirm(), buf);
  }
}



