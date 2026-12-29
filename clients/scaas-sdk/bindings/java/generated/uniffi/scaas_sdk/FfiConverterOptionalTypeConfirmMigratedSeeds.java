package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeConfirmMigratedSeeds implements FfiConverterRustBuffer<ConfirmMigratedSeeds> {
  INSTANCE;

  @Override
  public ConfirmMigratedSeeds read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeConfirmMigratedSeeds.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ConfirmMigratedSeeds value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeConfirmMigratedSeeds.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ConfirmMigratedSeeds value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeConfirmMigratedSeeds.INSTANCE.write(value, buf);
    }
  }
}



