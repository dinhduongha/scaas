package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeProfileKeychain implements FfiConverterRustBuffer<ProfileKeychain> {
  INSTANCE;

  @Override
  public ProfileKeychain read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeProfileKeychain.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ProfileKeychain value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeProfileKeychain.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ProfileKeychain value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeProfileKeychain.INSTANCE.write(value, buf);
    }
  }
}



