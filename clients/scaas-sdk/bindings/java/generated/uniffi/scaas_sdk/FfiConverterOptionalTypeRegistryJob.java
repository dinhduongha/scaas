package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeRegistryJob implements FfiConverterRustBuffer<RegistryJob> {
  INSTANCE;

  @Override
  public RegistryJob read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeRegistryJob.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(RegistryJob value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeRegistryJob.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(RegistryJob value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeRegistryJob.INSTANCE.write(value, buf);
    }
  }
}



