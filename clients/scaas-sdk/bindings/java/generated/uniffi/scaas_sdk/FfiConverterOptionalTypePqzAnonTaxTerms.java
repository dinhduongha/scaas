package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonTaxTerms implements FfiConverterRustBuffer<PqzAnonTaxTerms> {
  INSTANCE;

  @Override
  public PqzAnonTaxTerms read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonTaxTerms.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonTaxTerms value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonTaxTerms.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonTaxTerms value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonTaxTerms.INSTANCE.write(value, buf);
    }
  }
}



