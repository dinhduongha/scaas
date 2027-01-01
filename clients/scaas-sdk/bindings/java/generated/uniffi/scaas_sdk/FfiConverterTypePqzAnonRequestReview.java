package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRequestReview implements FfiConverterRustBuffer<PqzAnonRequestReview> {
  INSTANCE;

  @Override
  public PqzAnonRequestReview read(java.nio.ByteBuffer buf) {
    return new PqzAnonRequestReview(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRequestReview value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.terms()) +
            FfiConverterString.INSTANCE.allocationSize(value.learns()) +
            FfiConverterLong.INSTANCE.allocationSize(value.expiresAt()) +
            FfiConverterLong.INSTANCE.allocationSize(value.verdictValidUntil()) +
            FfiConverterString.INSTANCE.allocationSize(value.handoffHash())
      );
  }

  @Override
  public void write(PqzAnonRequestReview value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.terms(), buf);
      FfiConverterString.INSTANCE.write(value.learns(), buf);
      FfiConverterLong.INSTANCE.write(value.expiresAt(), buf);
      FfiConverterLong.INSTANCE.write(value.verdictValidUntil(), buf);
      FfiConverterString.INSTANCE.write(value.handoffHash(), buf);
  }
}



