package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustodyAttest implements FfiConverterRustBuffer<PqzAnonCustodyAttest> {
  INSTANCE;

  @Override
  public PqzAnonCustodyAttest read(java.nio.ByteBuffer buf) {
    return new PqzAnonCustodyAttest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodyRecord.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonCustodyAttest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.msig()) +
            FfiConverterTypePqzAnonCustodyRecord.INSTANCE.allocationSize(value.record()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.confirmed())
      );
  }

  @Override
  public void write(PqzAnonCustodyAttest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.msig(), buf);
      FfiConverterTypePqzAnonCustodyRecord.INSTANCE.write(value.record(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.confirmed(), buf);
  }
}



