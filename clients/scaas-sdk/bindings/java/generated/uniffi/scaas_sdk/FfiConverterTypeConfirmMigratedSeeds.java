package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmMigratedSeeds implements FfiConverterRustBuffer<ConfirmMigratedSeeds> {
  INSTANCE;

  @Override
  public ConfirmMigratedSeeds read(java.nio.ByteBuffer buf) {
    return new ConfirmMigratedSeeds(
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ConfirmMigratedSeeds value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.seeds())
      );
  }

  @Override
  public void write(ConfirmMigratedSeeds value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.seeds(), buf);
  }
}



