package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonExclude implements FfiConverterRustBuffer<PqzAnonExclude> {
  INSTANCE;

  @Override
  public PqzAnonExclude read(java.nio.ByteBuffer buf) {
    return new PqzAnonExclude(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonExclude value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.depositNo()) +
            FfiConverterString.INSTANCE.allocationSize(value.reference()) +
            FfiConverterString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope())
      );
  }

  @Override
  public void write(PqzAnonExclude value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.depositNo(), buf);
      FfiConverterString.INSTANCE.write(value.reference(), buf);
      FfiConverterString.INSTANCE.write(value.batch(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
  }
}



