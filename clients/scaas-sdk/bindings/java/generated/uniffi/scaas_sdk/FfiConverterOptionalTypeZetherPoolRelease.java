package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherPoolRelease implements FfiConverterRustBuffer<ZetherPoolRelease> {
  INSTANCE;

  @Override
  public ZetherPoolRelease read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherPoolRelease.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherPoolRelease value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherPoolRelease.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherPoolRelease value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherPoolRelease.INSTANCE.write(value, buf);
    }
  }
}



