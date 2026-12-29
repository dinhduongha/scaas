package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonViewImport implements FfiConverterRustBuffer<ZetherAnonViewImport> {
  INSTANCE;

  @Override
  public ZetherAnonViewImport read(java.nio.ByteBuffer buf) {
    return new ZetherAnonViewImport(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.read(buf),
      FfiConverterInt64Array.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonViewImport value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.check()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.issues()) +
            FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.allocationSize(value.versions()) +
            FfiConverterInt64Array.INSTANCE.allocationSize(value.outside()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.ownSeed())
      );
  }

  @Override
  public void write(ZetherAnonViewImport value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.check(), buf);
      FfiConverterBoolean.INSTANCE.write(value.issues(), buf);
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.write(value.versions(), buf);
      FfiConverterInt64Array.INSTANCE.write(value.outside(), buf);
      FfiConverterBoolean.INSTANCE.write(value.ownSeed(), buf);
  }
}



