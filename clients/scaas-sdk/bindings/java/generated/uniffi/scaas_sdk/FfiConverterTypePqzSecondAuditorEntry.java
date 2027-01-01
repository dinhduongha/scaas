package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorEntry implements FfiConverterRustBuffer<PqzSecondAuditorEntry> {
  INSTANCE;

  @Override
  public PqzSecondAuditorEntry read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorEntry(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzSecondAuditorForm.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorEntry value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.index()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterTypePqzSecondAuditorForm.INSTANCE.allocationSize(value.form()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.legs()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.stateCopy()) +
            FfiConverterLong.INSTANCE.allocationSize(value.landedBlock())
      );
  }

  @Override
  public void write(PqzSecondAuditorEntry value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.index(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterTypePqzSecondAuditorForm.INSTANCE.write(value.form(), buf);
      FfiConverterInteger.INSTANCE.write(value.legs(), buf);
      FfiConverterBoolean.INSTANCE.write(value.stateCopy(), buf);
      FfiConverterLong.INSTANCE.write(value.landedBlock(), buf);
  }
}



