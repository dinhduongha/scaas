package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAuditorOf implements FfiConverterRustBuffer<ZetherAuditorOf> {
  INSTANCE;

  @Override
  public ZetherAuditorOf read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAuditorOf.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAuditorOf value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAuditorOf.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAuditorOf value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAuditorOf.INSTANCE.write(value, buf);
    }
  }
}



