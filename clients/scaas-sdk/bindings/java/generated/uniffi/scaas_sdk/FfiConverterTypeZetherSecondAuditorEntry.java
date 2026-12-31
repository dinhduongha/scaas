package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorEntry implements FfiConverterRustBuffer<ZetherSecondAuditorEntry> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorEntry read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorEntry(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherSecondAuditorForm.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorEntry value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.index()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterTypeZetherSecondAuditorForm.INSTANCE.allocationSize(value.form()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.legs()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.stateCopy()) +
            FfiConverterLong.INSTANCE.allocationSize(value.landedBlock())
      );
  }

  @Override
  public void write(ZetherSecondAuditorEntry value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.index(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterTypeZetherSecondAuditorForm.INSTANCE.write(value.form(), buf);
      FfiConverterInteger.INSTANCE.write(value.legs(), buf);
      FfiConverterBoolean.INSTANCE.write(value.stateCopy(), buf);
      FfiConverterLong.INSTANCE.write(value.landedBlock(), buf);
  }
}



