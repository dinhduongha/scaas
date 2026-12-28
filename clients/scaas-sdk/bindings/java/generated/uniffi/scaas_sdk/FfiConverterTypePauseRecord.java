package uniffi.scaas_sdk;


public enum FfiConverterTypePauseRecord implements FfiConverterRustBuffer<PauseRecord> {
  INSTANCE;

  @Override
  public PauseRecord read(java.nio.ByteBuffer buf) {
    return new PauseRecord(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAdminAct.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PauseRecord value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.pausedUntil()) +
            FfiConverterLong.INSTANCE.allocationSize(value.cooldownUntil()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.refId()) +
            FfiConverterOptionalTypeAdminAct.INSTANCE.allocationSize(value.act())
      );
  }

  @Override
  public void write(PauseRecord value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.pausedUntil(), buf);
      FfiConverterLong.INSTANCE.write(value.cooldownUntil(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.refId(), buf);
      FfiConverterOptionalTypeAdminAct.INSTANCE.write(value.act(), buf);
  }
}



