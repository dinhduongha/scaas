package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditor implements FfiConverterRustBuffer<PqzSecondAuditor> {
  INSTANCE;

  @Override
  public PqzSecondAuditor read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditor(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditor value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(PqzSecondAuditor value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payId(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.confirm(), buf);
  }
}



