package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeSecretBytes implements FfiConverterRustBuffer<SecretBytes> {
  INSTANCE;

  @Override
  public SecretBytes read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeSecretBytes.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(SecretBytes value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeSecretBytes.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(SecretBytes value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeSecretBytes.INSTANCE.write(value, buf);
    }
  }
}



