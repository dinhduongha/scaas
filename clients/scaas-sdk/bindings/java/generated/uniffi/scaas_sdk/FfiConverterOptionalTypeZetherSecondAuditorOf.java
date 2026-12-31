package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherSecondAuditorOf implements FfiConverterRustBuffer<ZetherSecondAuditorOf> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorOf read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherSecondAuditorOf.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherSecondAuditorOf value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherSecondAuditorOf.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherSecondAuditorOf value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherSecondAuditorOf.INSTANCE.write(value, buf);
    }
  }
}



