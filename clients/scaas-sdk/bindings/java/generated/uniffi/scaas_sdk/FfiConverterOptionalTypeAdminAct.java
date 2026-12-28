package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeAdminAct implements FfiConverterRustBuffer<AdminAct> {
  INSTANCE;

  @Override
  public AdminAct read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeAdminAct.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(AdminAct value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeAdminAct.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(AdminAct value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeAdminAct.INSTANCE.write(value, buf);
    }
  }
}



