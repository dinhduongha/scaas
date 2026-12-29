package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonGroupDepositPublic implements FfiConverterRustBuffer<PqzAnonGroupDepositPublic> {
  INSTANCE;

  @Override
  public PqzAnonGroupDepositPublic read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonGroupDepositPublic.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonGroupDepositPublic value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonGroupDepositPublic.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonGroupDepositPublic value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonGroupDepositPublic.INSTANCE.write(value, buf);
    }
  }
}



