package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeProfileUnlock implements FfiConverterRustBuffer<ProfileUnlock> {
  INSTANCE;

  @Override
  public ProfileUnlock read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeProfileUnlock.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ProfileUnlock value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeProfileUnlock.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ProfileUnlock value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeProfileUnlock.INSTANCE.write(value, buf);
    }
  }
}



