package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonGroupDepositHidden implements FfiConverterRustBuffer<PqzAnonGroupDepositHidden> {
  INSTANCE;

  @Override
  public PqzAnonGroupDepositHidden read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonGroupDepositHidden.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonGroupDepositHidden value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonGroupDepositHidden.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonGroupDepositHidden value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonGroupDepositHidden.INSTANCE.write(value, buf);
    }
  }
}



