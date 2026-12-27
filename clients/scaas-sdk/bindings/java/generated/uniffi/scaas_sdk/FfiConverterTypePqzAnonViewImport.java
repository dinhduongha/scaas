package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonViewImport implements FfiConverterRustBuffer<PqzAnonViewImport> {
  INSTANCE;

  @Override
  public PqzAnonViewImport read(java.nio.ByteBuffer buf) {
    return new PqzAnonViewImport(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonVersion.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypeAnonDedication.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonViewImport value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.check()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterSequenceTypePqzAnonVersion.INSTANCE.allocationSize(value.versions()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.issuesNothingHere()) +
            FfiConverterSequenceTypeAnonDedication.INSTANCE.allocationSize(value.pools())
      );
  }

  @Override
  public void write(PqzAnonViewImport value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.check(), buf);
      FfiConverterBoolean.INSTANCE.write(value.confirmed(), buf);
      FfiConverterSequenceTypePqzAnonVersion.INSTANCE.write(value.versions(), buf);
      FfiConverterBoolean.INSTANCE.write(value.issuesNothingHere(), buf);
      FfiConverterSequenceTypeAnonDedication.INSTANCE.write(value.pools(), buf);
  }
}



