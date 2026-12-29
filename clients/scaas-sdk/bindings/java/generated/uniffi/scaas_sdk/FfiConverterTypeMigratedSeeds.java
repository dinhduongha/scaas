package uniffi.scaas_sdk;


public enum FfiConverterTypeMigratedSeeds implements FfiConverterRustBuffer<MigratedSeeds> {
  INSTANCE;

  @Override
  public MigratedSeeds read(java.nio.ByteBuffer buf) {
    return new MigratedSeeds(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(MigratedSeeds value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.seeds()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.labels())
      );
  }

  @Override
  public void write(MigratedSeeds value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.seeds(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.labels(), buf);
  }
}



