package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonViewExport implements FfiConverterRustBuffer<ZetherAnonViewExport> {
  INSTANCE;

  @Override
  public ZetherAnonViewExport read(java.nio.ByteBuffer buf) {
    return new ZetherAnonViewExport(
      FfiConverterTypeZetherAnonViewScope.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonViewExport value) {
      return (
            FfiConverterTypeZetherAnonViewScope.INSTANCE.allocationSize(value.scope()) +
            FfiConverterString.INSTANCE.allocationSize(value.check()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.issues()) +
            FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.allocationSize(value.versions()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.taxedEnvelopes())
      );
  }

  @Override
  public void write(ZetherAnonViewExport value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonViewScope.INSTANCE.write(value.scope(), buf);
      FfiConverterString.INSTANCE.write(value.check(), buf);
      FfiConverterBoolean.INSTANCE.write(value.issues(), buf);
      FfiConverterSequenceTypeZetherAnonVersion.INSTANCE.write(value.versions(), buf);
      FfiConverterBoolean.INSTANCE.write(value.taxedEnvelopes(), buf);
  }
}



