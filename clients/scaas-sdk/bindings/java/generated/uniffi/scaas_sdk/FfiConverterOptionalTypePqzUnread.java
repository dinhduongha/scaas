package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzUnread implements FfiConverterRustBuffer<PqzUnread> {
  INSTANCE;

  @Override
  public PqzUnread read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzUnread.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzUnread value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzUnread.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzUnread value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzUnread.INSTANCE.write(value, buf);
    }
  }
}



