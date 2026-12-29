package uniffi.scaas_sdk;


public enum FfiConverterTypeFreezeRecord implements FfiConverterRustBuffer<FreezeRecord> {
  INSTANCE;

  @Override
  public FreezeRecord read(java.nio.ByteBuffer buf) {
    return new FreezeRecord(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAdminAct.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(FreezeRecord value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.until()) +
            FfiConverterLong.INSTANCE.allocationSize(value.episodeStart()) +
            FfiConverterLong.INSTANCE.allocationSize(value.issuerCooldownUntil()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.recordBacked()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.recordId()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.refId()) +
            FfiConverterOptionalTypeAdminAct.INSTANCE.allocationSize(value.act())
      );
  }

  @Override
  public void write(FreezeRecord value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.until(), buf);
      FfiConverterLong.INSTANCE.write(value.episodeStart(), buf);
      FfiConverterLong.INSTANCE.write(value.issuerCooldownUntil(), buf);
      FfiConverterBoolean.INSTANCE.write(value.recordBacked(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.recordId(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.refId(), buf);
      FfiConverterOptionalTypeAdminAct.INSTANCE.write(value.act(), buf);
  }
}



