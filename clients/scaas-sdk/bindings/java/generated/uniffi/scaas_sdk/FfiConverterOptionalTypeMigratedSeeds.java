package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeMigratedSeeds implements FfiConverterRustBuffer<MigratedSeeds> {
  INSTANCE;

  @Override
  public MigratedSeeds read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeMigratedSeeds.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(MigratedSeeds value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeMigratedSeeds.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(MigratedSeeds value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeMigratedSeeds.INSTANCE.write(value, buf);
    }
  }
}



