package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeKdfParams implements FfiConverterRustBuffer<KdfParams> {
  INSTANCE;

  @Override
  public KdfParams read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeKdfParams.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(KdfParams value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeKdfParams.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(KdfParams value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeKdfParams.INSTANCE.write(value, buf);
    }
  }
}



