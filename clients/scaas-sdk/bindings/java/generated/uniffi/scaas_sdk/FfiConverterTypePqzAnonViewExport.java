package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonViewExport implements FfiConverterRustBuffer<PqzAnonViewExport> {
  INSTANCE;

  @Override
  public PqzAnonViewExport read(java.nio.ByteBuffer buf) {
    return new PqzAnonViewExport(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonViewExport value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.check()) +
            FfiConverterString.INSTANCE.allocationSize(value.terms()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.lines())
      );
  }

  @Override
  public void write(PqzAnonViewExport value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.check(), buf);
      FfiConverterString.INSTANCE.write(value.terms(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.lines(), buf);
  }
}



